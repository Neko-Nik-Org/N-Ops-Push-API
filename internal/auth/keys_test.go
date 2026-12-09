package auth

import "testing"

func TestKeys(t *testing.T) {
	k := NewKeys([]string{"key-one", "key-two"})
	fp1, ok1 := k.Match("key-one")
	fp2, ok2 := k.Match("key-two")
	if !ok1 || !ok2 {
		t.Fatal("configured key rejected")
	}
	if fp1 == fp2 || len(fp1) != 8 {
		t.Fatalf("fingerprints %q %q", fp1, fp2)
	}
	for _, bad := range []string{"", "key-on", "key-one ", "KEY-ONE"} {
		if _, ok := k.Match(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	if !NewKeys(nil).Empty() {
		t.Error("no keys should be Empty")
	}
	if _, ok := NewKeys(nil).Match(""); ok {
		t.Error("empty key set accepted a key")
	}
}
