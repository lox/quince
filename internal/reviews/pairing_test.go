package reviews

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestPairingExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Service{scopedOnly: true}
		caller := LocalCaller{UserID: "user_verified", InstallationID: 11, ThreadID: "T-00000000-0000-0000-0000-000000000001"}
		code, err := s.RequestPairing(caller, "Lox/Repo")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.PairingThread(11, "lox/other", code); err == nil {
			t.Fatal("accepted another repository")
		}
		time.Sleep(10*time.Minute - time.Second)
		if thread, err := s.PairingThread(11, "lox/repo", code); err != nil || thread != caller.ThreadID {
			t.Fatal(thread, err)
		}
		time.Sleep(time.Second)
		if _, err := s.PairingThread(11, "lox/repo", code); err == nil {
			t.Fatal("accepted expired code")
		}
	})
}
