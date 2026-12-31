package wire

import (
	"testing"
	"time"
)

func validTestPunch() *PunchMsg {
	return &PunchMsg{
		From:    "0123456789abcdef0123456789abcdef",
		To:      "fedcba9876543210fedcba9876543210",
		Session: "00112233445566778899aabbccddeeff",
		Mode:    PunchOffer,
		Host:    []string{"192.168.1.10:5000"},
		Srflx:   []string{"203.0.113.7:40000"},
		Path: []string{
			"0123456789abcdef0123456789abcdef",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"fedcba9876543210fedcba9876543210",
		},
		IssuedAt: time.Now(),
	}
}

func TestPunchMsgValidate(t *testing.T) {
	p := validTestPunch()
	if err := p.Validate(); err != nil {
		t.Fatalf("valid punch rejected: %v", err)
	}
	if p.PositionOf(p.Path[1]) != 1 || p.PositionOf("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") != -1 {
		t.Fatal("PositionOf mismatch")
	}

	mutate := []func(*PunchMsg){
		func(p *PunchMsg) { p.From = "bad" },
		func(p *PunchMsg) { p.Session = "zz" },
		func(p *PunchMsg) { p.Mode = "bogus" },
		func(p *PunchMsg) { p.Host = nil; p.Srflx = nil },
		func(p *PunchMsg) { p.Path = p.Path[:1] },
		func(p *PunchMsg) { p.Path[0] = p.To },
		func(p *PunchMsg) { p.Path[1] = p.From },
		func(p *PunchMsg) { p.IssuedAt = time.Time{} },
	}
	for i, fn := range mutate {
		q := *p
		q.Path = append([]string(nil), p.Path...)
		q.Host = append([]string(nil), p.Host...)
		q.Srflx = append([]string(nil), p.Srflx...)
		fn(&q)
		if err := q.Validate(); err == nil {
			t.Fatalf("mutation %d unexpectedly passed validation", i)
		}
	}
}
