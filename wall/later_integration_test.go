//go:build integration

package wall

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Through the real wall, a file AgentBus makes in its data folder after the
// wall started is hidden too: a new sign-in (subscriptions/ made during a
// turn), open.html after a restart of up (review of #200, 2026-11-30).
func TestRealSrtHidesWhatTheDataFolderGetsLater(t *testing.T) {
	w, here := realWall(t)
	if !here {
		return
	}
	root := realTemp(t)
	data, copies := filepath.Join(root, "agentbus"), filepath.Join(root, "agentbus-copies")
	copyDir := filepath.Join(copies, "ws_a")
	for _, d := range []string{filepath.Join(data, "bin"), copyDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(data, "token"), []byte("owner-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The command waits for "go" in its copy, then reads what was made after
	// it started.
	script := `i=0; while [ ! -f go ] && [ $i -lt 200 ]; do sleep 0.05; i=$((i+1)); done; ` +
		`cat ` + data + `/open.html > open 2>/dev/null; ` +
		`cat ` + data + `/subscriptions/claude.json > signin 2>/dev/null; echo done > done`
	args, _, err := w.Command(filepath.Join(root, "wall"), Spec{Level: Copy, Dir: copyDir, Own: []string{data, copies},
		Read: []string{filepath.Join(data, "bin")}}, []string{"/bin/sh", "-c", script})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Dir, cmd.Env = copyDir, Environ(os.Environ())
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second) // the wall is up
	if err := os.WriteFile(filepath.Join(data, "open.html"), []byte("signin-code"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(data, "subscriptions"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "subscriptions", "claude.json"), []byte("sign-in"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(copyDir, "go"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the wall: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(copyDir, "done")); err != nil || string(b) != "done\n" {
		t.Fatalf("the command did not run to its end: %v", err)
	}
	for _, f := range []string{"open", "signin"} {
		if b, _ := os.ReadFile(filepath.Join(copyDir, f)); len(b) != 0 {
			t.Errorf("the command in the wall read %s made after it started: %q", f, b)
		}
	}
}

// Through the real wall, the turn's own folders inside a hidden folder of
// AgentBus's come back read and written: a session home in the data folder (a
// runner that holds no secrets), and a copy made before 0.6.9 under
// <data>/sessions. On Linux srt binds an allowRead folder back read-only, so
// this holds only with the folder in allowWrite too (Spec.Opened).
func TestRealSrtTheTurnsOwnFoldersInAHiddenOneAreWritten(t *testing.T) {
	w, here := realWall(t)
	if !here {
		return
	}
	root := realTemp(t)
	data, copies := filepath.Join(root, "agentbus"), filepath.Join(root, "agentbus-copies")
	copyDir, home := filepath.Join(data, "sessions", "ws_old"), filepath.Join(data, "homes", "s_a")
	for _, d := range []string{filepath.Join(data, "bin"), copyDir, home, copies} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// The harness's login file in the session home is hidden (Spec.Hide), even
	// though the home comes back through allowRead (srt keeps a file's
	// denyRead inside an allowRead folder).
	login := filepath.Join(home, ".claude", ".credentials.json")
	if err := os.MkdirAll(filepath.Dir(login), 0o700); err != nil {
		t.Fatal(err)
	}
	for f, body := range map[string]string{"token": "owner-token", "sessions/ws_old/file.txt": "mine", "homes/s_a/.rc": "rc",
		"homes/s_a/.claude/.credentials.json": "login"} {
		if err := os.WriteFile(filepath.Join(data, f), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := `cat ` + data + `/token > ` + home + `/token 2>/dev/null; cat file.txt > read; cat ` + home + `/.rc > rc; ` +
		`cat ` + login + ` > login 2>/dev/null; echo written > ` + home + `/new; echo done > done`
	args, _, err := w.Command(filepath.Join(root, "wall"), Spec{Level: Copy, Dir: copyDir, Keep: []string{home}, Hide: []string{login},
		Own: []string{data, copies}, Read: []string{filepath.Join(data, "bin")}}, []string{"/bin/sh", "-c", script})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Dir, cmd.Env = copyDir, Environ(os.Environ())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the wall: %v %s", err, out)
	}
	for f, want := range map[string]string{"sessions/ws_old/done": "done\n", "sessions/ws_old/read": "mine", "sessions/ws_old/rc": "rc", "homes/s_a/new": "written\n"} {
		if b, err := os.ReadFile(filepath.Join(data, f)); err != nil || string(b) != want {
			t.Errorf("%s: %q %v, want %q", f, b, err, want)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(home, "token")); len(b) != 0 {
		t.Errorf("the command in the wall read the token: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(copyDir, "login")); len(b) != 0 {
		t.Errorf("the command in the wall read the login file in its home: %q", b)
	}
}
