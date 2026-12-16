package hostmatcher

import (
	"testing"
)

func Test_hostMatcher_Match(t *testing.T) {

	tests := []struct {
		name  string
		rules []string
		match string
		want  bool
	}{
		{
			rules: []string{
				"*/hello",
			},
			match: "local.host/hello",
			want:  true,
		},
		{
			rules: []string{
				"local.host/*",
			},
			match: "local.host/hello",
			want:  true,
		},
		{
			rules: []string{
				"local.host/*",
			},
			match: "local.host/hello/world",
			want:  false,
		},
		{
			rules: []string{
				"local.host/**",
			},
			match: "local.host/hello/world",
			want:  true,
		},
		{
			rules: []string{
				"*.host",
			},
			match: "local.host",
			want:  true,
		},
		{
			rules: []string{
				"*.host",
			},
			match: "local.nohost",
			want:  false,
		},
		{
			rules: []string{
				"10.0.0.0/8",
			},
			match: "10.1.2.3:443",
			want:  true,
		},
		{
			rules: []string{
				"10.0.0.0/8",
			},
			match: "10.1.2.3",
			want:  true,
		},
		{
			rules: []string{
				"10.0.0.0/8",
			},
			match: "11.1.2.3:443",
			want:  false,
		},
		{
			rules: []string{
				"fd00::/8",
			},
			match: "[fd00::1]:443",
			want:  true,
		},
		{
			rules: []string{
				"10.0.0.0/8/hello",
			},
			match: "10.1.2.3/hello",
			want:  true,
		},
		{
			rules: []string{
				"10.0.0.0/8/hello",
			},
			match: "10.1.2.3/world",
			want:  false,
		},
		{
			rules: []string{
				"10.1.2.3/hello",
			},
			match: "10.1.2.3/hello",
			want:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := NewMatcher(tt.rules)
			if got := m.Match(tt.match); got != tt.want {
				t.Errorf("Match() = %v, want %v", got, tt.want)
			}
		})
	}
}
