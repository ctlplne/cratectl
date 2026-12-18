// SPDX-License-Identifier: BUSL-1.1

// Package csel parses and evaluates a bounded subset of the content selector
// expression language that Sonatype Nexus Repository uses: comparisons of
// an attribute with a quoted string, combined with "and" and "or" ("&&" and
// "||") and grouped with parentheses. Comparisons are == (equal), != (not
// equal), =^ (starts with) and =~ (an RE2 regular expression that must match
// the whole value). A comparison of an attribute the content lacks is false,
// whatever its operator, so a selector never matches by omission.
package csel

import (
	"errors"
	"regexp"
	"strings"
)

// Bounds on one expression.
const (
	MaxLength      = 1024
	MaxComparisons = 32
	MaxDepth       = 8
	maxPattern     = 256
)

// ErrExpression reports an expression outside the supported language.
var ErrExpression = errors.New("invalid content selector expression")

// Expr is a parsed expression.
type Expr struct {
	op          string // "and", "or" or a comparison operator
	left, right *Expr
	attribute   string
	value       string
	pattern     *regexp.Regexp
}

// Parse parses expr, accepting only the attributes allowed names.
func Parse(expr string, allowed map[string]bool) (*Expr, error) {
	if expr == "" || len(expr) > MaxLength {
		return nil, ErrExpression
	}
	tokens, err := lex(expr)
	if err != nil {
		return nil, err
	}
	p := &parser{tokens: tokens, allowed: allowed}
	e, err := p.or(0)
	if err != nil || p.at < len(p.tokens) {
		return nil, ErrExpression
	}
	return e, nil
}

// Match evaluates the expression over the content's attributes.
func (e *Expr) Match(values map[string]string) bool {
	switch e.op {
	case "and":
		return e.left.Match(values) && e.right.Match(values)
	case "or":
		return e.left.Match(values) || e.right.Match(values)
	}
	value, ok := values[e.attribute]
	if !ok {
		return false
	}
	switch e.op {
	case "==":
		return value == e.value
	case "!=":
		return value != e.value
	case "=^":
		return strings.HasPrefix(value, e.value)
	case "=~":
		return e.pattern.MatchString(value)
	}
	return false
}

type token struct {
	kind, text string // kind: "word", "string", "op", "(", ")"
}

func lex(s string) ([]token, error) {
	var out []token
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '(' || c == ')':
			out = append(out, token{string(c), string(c)})
			i++
		case c == '"' || c == '\'':
			var b strings.Builder
			j := i + 1
			for ; j < len(s) && s[j] != c; j++ {
				if s[j] == '\\' {
					j++
					if j >= len(s) || (s[j] != c && s[j] != '\\') {
						return nil, ErrExpression
					}
				}
				if s[j] < 0x20 {
					return nil, ErrExpression
				}
				b.WriteByte(s[j])
			}
			if j >= len(s) {
				return nil, ErrExpression
			}
			out = append(out, token{"string", b.String()})
			i = j + 1
		case strings.HasPrefix(s[i:], "==") || strings.HasPrefix(s[i:], "!=") || strings.HasPrefix(s[i:], "=^") || strings.HasPrefix(s[i:], "=~"):
			out = append(out, token{"op", s[i : i+2]})
			i += 2
		case strings.HasPrefix(s[i:], "&&"):
			out = append(out, token{"word", "and"})
			i += 2
		case strings.HasPrefix(s[i:], "||"):
			out = append(out, token{"word", "or"})
			i += 2
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_':
			j := i
			for j < len(s) && (s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z' || s[j] >= '0' && s[j] <= '9' || s[j] == '_' || s[j] == '.') {
				j++
			}
			out = append(out, token{"word", s[i:j]})
			i = j
		default:
			return nil, ErrExpression
		}
	}
	return out, nil
}

type parser struct {
	tokens      []token
	at          int
	comparisons int
	allowed     map[string]bool
}

func (p *parser) peek() token {
	if p.at < len(p.tokens) {
		return p.tokens[p.at]
	}
	return token{}
}

func (p *parser) or(depth int) (*Expr, error) {
	left, err := p.and(depth)
	if err != nil {
		return nil, err
	}
	for p.peek() == (token{"word", "or"}) {
		p.at++
		right, err := p.and(depth)
		if err != nil {
			return nil, err
		}
		left = &Expr{op: "or", left: left, right: right}
	}
	return left, nil
}

func (p *parser) and(depth int) (*Expr, error) {
	left, err := p.unit(depth)
	if err != nil {
		return nil, err
	}
	for p.peek() == (token{"word", "and"}) {
		p.at++
		right, err := p.unit(depth)
		if err != nil {
			return nil, err
		}
		left = &Expr{op: "and", left: left, right: right}
	}
	return left, nil
}

func (p *parser) unit(depth int) (*Expr, error) {
	if p.peek().kind == "(" {
		if depth >= MaxDepth {
			return nil, ErrExpression
		}
		p.at++
		e, err := p.or(depth + 1)
		if err != nil || p.peek().kind != ")" {
			return nil, ErrExpression
		}
		p.at++
		return e, nil
	}
	if p.at+3 > len(p.tokens) {
		return nil, ErrExpression
	}
	attribute, op, value := p.tokens[p.at], p.tokens[p.at+1], p.tokens[p.at+2]
	if attribute.kind != "word" || !p.allowed[attribute.text] || op.kind != "op" || value.kind != "string" {
		return nil, ErrExpression
	}
	p.at += 3
	if p.comparisons++; p.comparisons > MaxComparisons {
		return nil, ErrExpression
	}
	e := &Expr{op: op.text, attribute: attribute.text, value: value.text}
	if op.text == "=~" {
		if len(value.text) > maxPattern {
			return nil, ErrExpression
		}
		pattern, err := regexp.Compile("^(?:" + value.text + ")$")
		if err != nil {
			return nil, ErrExpression
		}
		e.pattern = pattern
	}
	return e, nil
}
