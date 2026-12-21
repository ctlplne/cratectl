// SPDX-License-Identifier: BUSL-1.1
package store

import "testing"

// A schedule needs a long enough interval and age, a bounded reason, and an
// administrator's explicit consent exactly when it is enabled; it can be
// made due at once only while enabled.
func TestPurgeScheduleRequestValidation(t *testing.T) {
	valid := PurgeScheduleRequest{PurgeScheduleSettings: PurgeScheduleSettings{IntervalSeconds: 3600, RetiredSeconds: 3600, MaxTargets: 100,
		Reason: "Purge long-retired releases", Enabled: true}, AuthorizeFuturePurges: true}
	if err := valid.validate(); err != nil {
		t.Fatal(err)
	}
	disabled := valid
	disabled.Enabled, disabled.AuthorizeFuturePurges = false, false
	if err := disabled.validate(); err != nil {
		t.Fatal("disabled", err)
	}
	for name, mutate := range map[string]func(*PurgeScheduleRequest){
		"short interval":          func(r *PurgeScheduleRequest) { r.IntervalSeconds = 3599 },
		"long interval":           func(r *PurgeScheduleRequest) { r.IntervalSeconds = 31536001 },
		"young retirement":        func(r *PurgeScheduleRequest) { r.RetiredSeconds = 3599 },
		"no targets":              func(r *PurgeScheduleRequest) { r.MaxTargets = 0 },
		"too many targets":        func(r *PurgeScheduleRequest) { r.MaxTargets = MaxPurgeTargets + 1 },
		"no reason":               func(r *PurgeScheduleRequest) { r.Reason = "" },
		"padded reason":           func(r *PurgeScheduleRequest) { r.Reason = " Purge " },
		"enabled without consent": func(r *PurgeScheduleRequest) { r.AuthorizeFuturePurges = false },
		"consent while disabled":  func(r *PurgeScheduleRequest) { r.Enabled = false },
		"run while disabled": func(r *PurgeScheduleRequest) {
			r.Enabled, r.AuthorizeFuturePurges, r.RunImmediately = false, false, true
		},
		"negative revision": func(r *PurgeScheduleRequest) { r.ExpectedRevision = -1 },
	} {
		r := valid
		mutate(&r)
		if r.validate() == nil {
			t.Fatal("accepted", name)
		}
	}
}

func TestPurgeScheduleFitsCompleteVersion(t *testing.T) {
	for _, tc := range []struct {
		format  string
		enabled bool
		limit   int
		want    bool
	}{
		{"generic", true, 1, true},
		{"go", false, 1, true},
		{"go", true, 1, false},
		{"go", true, 2, false},
		{"go", true, 3, true},
		{"go", true, 4, true},
	} {
		settings := PurgeScheduleSettings{Enabled: tc.enabled, MaxTargets: tc.limit}
		if settings.fits(Repository{Format: tc.format}) != tc.want {
			t.Errorf("wrong purge capacity for %+v", tc)
		}
	}
}
