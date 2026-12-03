package model

import "testing"

func TestCNSALevelMeets(t *testing.T) {
	cases := []struct {
		have, require CNSALevel
		want          bool
	}{
		{CNSA2, CNSA2, true},
		{CNSA2, CNSA1, true},
		{CNSA1, CNSA1, true},
		{CNSA1, CNSA2, false},
		{CNSANone, CNSA1, false},
		// Unknown never passes a gate: compliance must not rest on a guess.
		{CNSAUnknown, CNSA1, false},
		{"", CNSA1, false},
		// No requirement: everything passes.
		{CNSANone, "", true},
	}
	for _, c := range cases {
		// Act
		got := c.have.Meets(c.require)

		// Assert
		if got != c.want {
			t.Errorf("%q.Meets(%q) = %v, want %v", c.have, c.require, got, c.want)
		}
	}
}
