package accounts

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPasswordHashAndVerify(t *testing.T) {
	hash, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("hash = %s", hash)
	}
	if ok, err := VerifyPassword(hash, "correct horse battery"); !ok || err != nil {
		t.Fatalf("verify correct: %v %v", ok, err)
	}
	if ok, err := VerifyPassword(hash, "correct horse batterY"); ok || err != nil {
		t.Fatalf("verify wrong: %v %v", ok, err)
	}
	other, _ := HashPassword("correct horse battery")
	if other == hash {
		t.Fatal("salt not random")
	}
}

func TestPasswordRules(t *testing.T) {
	for _, pw := range []string{"short", strings.Repeat("x", MaxPasswordLength+1)} {
		if _, err := HashPassword(pw); !errors.Is(err, ErrWeakPassword) {
			t.Fatalf("%d chars: err = %v", len(pw), err)
		}
	}
	if ok, err := VerifyPassword(dummyHash, strings.Repeat("x", MaxPasswordLength+1)); ok || err != nil {
		t.Fatal("over-long password must fail without hashing")
	}
	if _, err := VerifyPassword("$bcrypt$x", "whatever-password"); err == nil {
		t.Fatal("unknown hash format accepted")
	}
}

func TestNormalizeEmail(t *testing.T) {
	got, err := NormalizeEmail("  Tech@Garage.EXAMPLE ")
	if err != nil || got != "tech@garage.example" {
		t.Fatalf("got %q %v", got, err)
	}
	for _, bad := range []string{"", "nope", "@x", "x@", "a b@c"} {
		if _, err := NormalizeEmail(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestLimiter(t *testing.T) {
	clock := time.Unix(0, 0)
	l := newLimiter(time.Minute, 2, 3)
	l.now = func() time.Time { return clock }
	l.fail("a", "ip")
	l.fail("a", "ip")
	if l.allow("a", "ip") {
		t.Fatal("email limit not applied")
	}
	if !l.allow("b", "ip") {
		t.Fatal("other email from same IP blocked too early")
	}
	l.fail("b", "ip")
	if l.allow("c", "ip") {
		t.Fatal("IP limit not applied")
	}
	l.reset("a")
	if l.allow("a", "other-ip") != true {
		t.Fatal("reset did not clear email")
	}
	clock = clock.Add(time.Minute)
	if !l.allow("a", "ip") || !l.allow("c", "ip") {
		t.Fatal("window did not expire")
	}
}
