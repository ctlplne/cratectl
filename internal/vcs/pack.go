// SPDX-License-Identifier: BUSL-1.1
package vcs

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"container/list"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// ErrMissing is what a base lookup returns for an object it does not hold.
var ErrMissing = errors.New("git object not stored")

// Object is one object a pack holds.
type Object struct {
	ID, Kind string
	Content  []byte
}

type limits struct {
	pack, object, inflated int64
	objects                int
	cache                  int64
}

var packLimits = limits{pack: MaxPackBytes, object: MaxObjectBytes, inflated: MaxInflated, objects: MaxObjects, cache: 32 << 20}

var kinds = map[byte]string{1: "commit", 2: "tree", 3: "blob", 4: "tag"}

type entry struct {
	off, data, size int64
	typ             byte
	baseOff         int64
	baseID          string
	id, kind        string
}

type countingReader struct {
	r   *bufio.Reader
	off int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.off += int64(n)
	return n, err
}

func (c *countingReader) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil {
		c.off++
	}
	return b, err
}

// ReadPack reads a version 2 or 3 pack from r, spooled to a private
// temporary file in dir, verifies its checksum and resolves its deltas.
// A delta whose base is not in the pack (a thin pack) takes the base from
// base, which returns ErrMissing for objects it does not hold; nil refuses
// thin packs. emit is called once per distinct object, after its name is
// computed from its content.
func ReadPack(r io.Reader, dir string, base func(id string) (string, []byte, error), emit func(Object) error) (int, error) {
	lim := packLimits
	f, err := os.CreateTemp(dir, "cratectl-pack-*")
	if err != nil {
		return 0, err
	}
	defer func() { f.Close(); os.Remove(f.Name()) }()
	size, err := io.Copy(f, io.LimitReader(r, lim.pack+1))
	if err != nil {
		return 0, err
	}
	if size > lim.pack {
		return 0, invalid("the pack exceeds its size limit")
	}
	if size < 32 {
		return 0, invalid("truncated pack")
	}
	sum := crypt.NewGitHash()
	if _, err := io.Copy(sum, io.NewSectionReader(f, 0, size-20)); err != nil {
		return 0, err
	}
	trailer := make([]byte, 20)
	if _, err := f.ReadAt(trailer, size-20); err != nil || !bytes.Equal(trailer, sum.Sum()) {
		return 0, invalid("the pack checksum does not match")
	}
	header := make([]byte, 12)
	if _, err := f.ReadAt(header, 0); err != nil {
		return 0, err
	}
	version := binary.BigEndian.Uint32(header[4:8])
	count := int64(binary.BigEndian.Uint32(header[8:12]))
	if string(header[:4]) != "PACK" || (version != 2 && version != 3) {
		return 0, invalid("not a version 2 or 3 pack")
	}
	if count > int64(lim.objects) {
		return 0, invalid("the pack holds too many objects")
	}
	p := &packReader{f: f, lim: lim, base: base, emit: emit, byOff: map[int64]int{}, byID: map[string]int{}, cache: newCache(lim.cache), emitted: map[string]bool{}}
	cr := &countingReader{r: bufio.NewReaderSize(io.NewSectionReader(f, 12, size-32), 64<<10), off: 12}
	for k := int64(0); k < count; k++ {
		e := entry{off: cr.off}
		c, err := cr.ReadByte()
		if err != nil {
			return 0, invalid("truncated pack entry")
		}
		e.typ = (c >> 4) & 7
		e.size = int64(c & 15)
		for shift := 4; c&0x80 != 0; shift += 7 {
			if shift > 56 {
				return 0, invalid("malformed pack entry size")
			}
			if c, err = cr.ReadByte(); err != nil {
				return 0, invalid("truncated pack entry")
			}
			e.size |= int64(c&0x7f) << shift
		}
		switch e.typ {
		case 1, 2, 3, 4:
			if e.size > lim.object {
				return 0, invalid("an object exceeds its size limit")
			}
		case 6:
			if c, err = cr.ReadByte(); err != nil {
				return 0, invalid("truncated pack entry")
			}
			back := int64(c & 0x7f)
			for c&0x80 != 0 {
				if c, err = cr.ReadByte(); err != nil || back > 1<<40 {
					return 0, invalid("malformed delta base offset")
				}
				back = ((back + 1) << 7) | int64(c&0x7f)
			}
			e.baseOff = e.off - back
			if _, ok := p.byOff[e.baseOff]; back == 0 || !ok {
				return 0, invalid("a delta's base offset names no earlier entry")
			}
		case 7:
			raw := make([]byte, 20)
			if _, err := io.ReadFull(cr, raw); err != nil {
				return 0, invalid("truncated pack entry")
			}
			e.baseID = hex.EncodeToString(raw)
		default:
			return 0, invalid("unknown pack entry type")
		}
		if e.typ >= 6 && e.size > lim.object+1<<20 {
			return 0, invalid("a delta exceeds its size limit")
		}
		e.data = cr.off
		data, err := inflate(cr, e.size)
		if err != nil {
			return 0, err
		}
		p.byOff[e.off] = len(p.entries)
		if e.typ <= 4 {
			e.kind = kinds[e.typ]
			e.id = crypt.GitObjectID(e.kind, data)
			p.entries = append(p.entries, e)
			if err := p.resolved(len(p.entries)-1, data); err != nil {
				return 0, err
			}
			continue
		}
		p.entries = append(p.entries, e)
	}
	if cr.off != size-20 {
		return 0, invalid("the pack has data after its last entry")
	}
	if err := p.resolveDeltas(); err != nil {
		return 0, err
	}
	return len(p.emitted), nil
}

// inflate reads one zlib stream of exactly size bytes, consuming no more
// input than the stream holds.
func inflate(r io.Reader, size int64) ([]byte, error) {
	z, err := zlib.NewReader(r)
	if err != nil {
		return nil, invalid("malformed pack entry data")
	}
	data, err := io.ReadAll(io.LimitReader(z, size+1))
	if err != nil || int64(len(data)) != size {
		return nil, invalid("pack entry data does not match its size")
	}
	return data, nil
}

type packReader struct {
	f        *os.File
	lim      limits
	base     func(string) (string, []byte, error)
	emit     func(Object) error
	entries  []entry
	byOff    map[int64]int
	byID     map[string]int
	cache    *cache
	emitted  map[string]bool
	inflated int64
}

// resolved records entry k's content and emits it the first time its name
// is seen.
func (p *packReader) resolved(k int, data []byte) error {
	e := &p.entries[k]
	if _, seen := p.byID[e.id]; !seen {
		p.byID[e.id] = k
	}
	p.cache.put(k, data)
	if p.emitted[e.id] {
		return nil
	}
	p.inflated += int64(len(data))
	if p.inflated > p.lim.inflated {
		return invalid("the pack's objects exceed their total size limit")
	}
	p.emitted[e.id] = true
	return p.emit(Object{ID: e.id, Kind: e.kind, Content: data})
}

func (p *packReader) resolveDeltas() error {
	byOff := map[int64][]int{}
	byID := map[string][]int{}
	pending := 0
	for k, e := range p.entries {
		switch e.typ {
		case 6:
			byOff[e.baseOff] = append(byOff[e.baseOff], k)
			pending++
		case 7:
			byID[e.baseID] = append(byID[e.baseID], k)
			pending++
		}
	}
	stack := []int{}
	missing := map[string]bool{}
	for k, e := range p.entries {
		if e.typ <= 4 {
			stack = append(stack, k)
		}
	}
	apply := func(kids []int, kind string, base []byte) error {
		for _, kid := range kids {
			e := &p.entries[kid]
			delta, err := p.inflateAt(*e)
			if err != nil {
				return err
			}
			out, err := applyDelta(base, delta, p.lim.object)
			if err != nil {
				return err
			}
			e.kind = kind
			e.id = crypt.GitObjectID(kind, out)
			if err := p.resolved(kid, out); err != nil {
				return err
			}
			stack = append(stack, kid)
			pending--
		}
		return nil
	}
	for {
		for len(stack) > 0 {
			k := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			e := p.entries[k]
			kids := byOff[e.off]
			delete(byOff, e.off)
			if p.byID[e.id] == k {
				kids = append(kids, byID[e.id]...)
				delete(byID, e.id)
			}
			if len(kids) == 0 {
				continue
			}
			kind, data, err := p.content(k, 0)
			if err != nil {
				return err
			}
			if err := apply(kids, kind, data); err != nil {
				return err
			}
		}
		if pending == 0 {
			return nil
		}
		// Bases outside the pack: a thin pack's. Each is looked up once.
		progress := false
		for id, kids := range byID {
			if p.base == nil {
				return invalid("a delta's base is not in the pack")
			}
			if missing[id] {
				continue
			}
			kind, data, err := p.base(id)
			if errors.Is(err, ErrMissing) {
				missing[id] = true
				continue
			}
			if err != nil {
				return err
			}
			delete(byID, id)
			if err := apply(kids, kind, data); err != nil {
				return err
			}
			progress = true
			break
		}
		if !progress {
			return invalid("a delta's base is missing")
		}
	}
}

func (p *packReader) inflateAt(e entry) ([]byte, error) {
	r := bufio.NewReaderSize(io.NewSectionReader(p.f, e.data, 1<<62), 32<<10)
	return inflate(&countingReader{r: r}, e.size)
}

// content returns a resolved entry's content, rebuilding it from the pack
// when the cache no longer holds it.
func (p *packReader) content(k, depth int) (string, []byte, error) {
	e := p.entries[k]
	if data, ok := p.cache.get(k); ok {
		return e.kind, data, nil
	}
	if depth > 10000 {
		return "", nil, invalid("a delta chain is too deep")
	}
	raw, err := p.inflateAt(e)
	if err != nil {
		return "", nil, err
	}
	var kind string
	var base []byte
	switch e.typ {
	case 1, 2, 3, 4:
		p.cache.put(k, raw)
		return e.kind, raw, nil
	case 6:
		kind, base, err = p.content(p.byOff[e.baseOff], depth+1)
	case 7:
		if bk, ok := p.byID[e.baseID]; ok && bk != k {
			kind, base, err = p.content(bk, depth+1)
		} else if p.base != nil {
			kind, base, err = p.base(e.baseID)
		} else {
			err = invalid("a delta's base is not in the pack")
		}
	}
	if err != nil {
		return "", nil, err
	}
	out, err := applyDelta(base, raw, p.lim.object)
	if err != nil {
		return "", nil, err
	}
	p.cache.put(k, out)
	return kind, out, nil
}

// applyDelta rebuilds an object from its base and a git delta.
func applyDelta(base, delta []byte, limit int64) ([]byte, error) {
	src, n := binary.Uvarint(delta)
	if n <= 0 || src != uint64(len(base)) {
		return nil, invalid("a delta does not match its base")
	}
	delta = delta[n:]
	dst, n := binary.Uvarint(delta)
	if n <= 0 || dst > uint64(limit) {
		return nil, invalid("a delta's result exceeds its size limit")
	}
	delta = delta[n:]
	out := make([]byte, 0, dst)
	for len(delta) > 0 {
		op := delta[0]
		delta = delta[1:]
		switch {
		case op&0x80 != 0:
			var off, size uint64
			for i := 0; i < 4; i++ {
				if op&(1<<i) != 0 {
					if len(delta) == 0 {
						return nil, invalid("truncated delta")
					}
					off |= uint64(delta[0]) << (8 * i)
					delta = delta[1:]
				}
			}
			for i := 0; i < 3; i++ {
				if op&(0x10<<i) != 0 {
					if len(delta) == 0 {
						return nil, invalid("truncated delta")
					}
					size |= uint64(delta[0]) << (8 * i)
					delta = delta[1:]
				}
			}
			if size == 0 {
				size = 0x10000
			}
			if off+size > uint64(len(base)) || uint64(len(out))+size > dst {
				return nil, invalid("a delta copies outside its base")
			}
			out = append(out, base[off:off+size]...)
		case op != 0:
			if int(op) > len(delta) || uint64(len(out))+uint64(op) > dst {
				return nil, invalid("a delta inserts beyond its result")
			}
			out = append(out, delta[:op]...)
			delta = delta[op:]
		default:
			return nil, invalid("a delta has a reserved instruction")
		}
	}
	if uint64(len(out)) != dst {
		return nil, invalid("a delta's result has the wrong size")
	}
	return out, nil
}

// cache keeps recently resolved contents within a byte budget.
type cache struct {
	budget, used int64
	order        *list.List
	items        map[int]*list.Element
}

type cached struct {
	k    int
	data []byte
}

func newCache(budget int64) *cache {
	return &cache{budget: budget, order: list.New(), items: map[int]*list.Element{}}
}

func (c *cache) get(k int) ([]byte, bool) {
	if el, ok := c.items[k]; ok {
		c.order.MoveToFront(el)
		return el.Value.(cached).data, true
	}
	return nil, false
}

func (c *cache) put(k int, data []byte) {
	if int64(len(data)) > c.budget/4 {
		return
	}
	if el, ok := c.items[k]; ok {
		c.order.MoveToFront(el)
		return
	}
	c.items[k] = c.order.PushFront(cached{k, data})
	c.used += int64(len(data))
	for c.used > c.budget {
		el := c.order.Back()
		v := el.Value.(cached)
		c.order.Remove(el)
		delete(c.items, v.k)
		c.used -= int64(len(v.data))
	}
}
