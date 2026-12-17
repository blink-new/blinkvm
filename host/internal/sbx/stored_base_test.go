package sbx

import "testing"

func TestStoredZeroBaseCompatible(t *testing.T) {
	cases := []struct {
		name      string
		chainBase string
		hostBase  string
		want      bool
	}{
		// Exact matches
		{"exact unshaped prefix", "z1.sandbox-default:2", "z1.sandbox-default:2", true},
		{"exact unshaped with sizes", "z1.sandbox-default:2.2147483648.23916904448", "z1.sandbox-default:2", true},
		{"exact shaped with sizes", "z1.sandbox-default:2~4c4096m.4294967296.23916904448", "z1.sandbox-default:2~4c4096m", true},
		{"exact team template", "z1.u7cebe61d9b10d0e885b72021be0102de.2147483648.23916904448", "z1.u7cebe61d9b10d0e885b72021be0102de", true},
		{"exact unversioned pinned", "z1.v7.67108864.134217728", "z1.v7", true},

		// Cross-version same template family (z1. empty-base chains)
		{"default :2 on :3", "z1.sandbox-default:2.2147483648.23916904448", "z1.sandbox-default:3", true},
		{"default :1 on :3", "z1.sandbox-default:1.2147483648.23916904448", "z1.sandbox-default:3", true},
		{"default :3 on :2 rollback", "z1.sandbox-default:3.2147483648.23916904448", "z1.sandbox-default:2", true},
		{"code-interpreter blinkvm-2c on blinkvm-4", "z1.code-interpreter-v1:blinkvm-2c.2147483648.25999441920", "z1.code-interpreter-v1:blinkvm-4", true},
		{"semver version bump", "z1.sandbox-default:2.1.2147483648.23916904448", "z1.sandbox-default:2.2", true},
		{"kept prefix without sizes", "z1.sandbox-default:2", "z1.sandbox-default:3", true},
		{"shaped :2~4c4096m on :3~4c4096m", "z1.sandbox-default:2~4c4096m.4294967296.23916904448", "z1.sandbox-default:3~4c4096m", true},

		// Rejections
		{"different template family", "z1.sandbox-default:2.2147483648.23916904448", "z1.code-interpreter-v1:blinkvm-4", false},
		{"shaped shape mismatch", "z1.sandbox-default:2~4c4096m.4294967296.23916904448", "z1.sandbox-default:3~2c2048m", false},
		{"shaped vs unshaped", "z1.sandbox-default:2~4c4096m.4294967296.23916904448", "z1.sandbox-default:3", false},
		{"unshaped vs shaped", "z1.sandbox-default:2.2147483648.23916904448", "z1.sandbox-default:3~4c4096m", false},
		{"unversioned pinned mismatch", "z1.v7.67108864.134217728", "z1.v8", false},
		{"team template mismatch", "z1.u11111111111111111111111111111111.2147483648.23916904448", "z1.u22222222222222222222222222222222", false},
		{"empty hostBase", "z1.sandbox-default:2.2147483648.23916904448", "", false},
		{"non-z1 chain", "sandbox-default:2", "z1.sandbox-default:3", false},
		{"non-z1 hostBase", "z1.sandbox-default:2.4096.8192", "sandbox-default:3", false},
		{"missing family before colon", "z1.:2.4096.8192", "z1.:3", false},
		{"missing version after colon", "z1.sandbox-default:.4096.8192", "z1.sandbox-default:3", false},
	}
	for _, tc := range cases {
		if got := StoredZeroBaseCompatible(tc.chainBase, tc.hostBase); got != tc.want {
			t.Errorf("%s: StoredZeroBaseCompatible(%q, %q) = %v, want %v", tc.name, tc.chainBase, tc.hostBase, got, tc.want)
		}
	}
}
