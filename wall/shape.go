package wall

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
)

// ErrPattern is why a wall is not started: a path in its settings holds a
// character srt reads as a pattern. Fixed wording, naming no path.
var ErrPattern = errors.New("wall: a folder's path holds a character srt reads as a pattern (* ? [ ]), so the wall was not started")

// The values the Copy wall's settings hold besides their two lists of paths,
// as json.Marshal writes them. Spec.Settings builds them; exact reads them
// back by its own copy here, so a change to one without the other refuses.
const (
	shapeDeniedDomains = `[]`
	shapeMachLookup    = `["com.apple.trustd.agent"]`
	shapeTrue          = `true`
)

// exact is the one rule on what settings a wall may hand srt (found in
// review 2026-11-28: a check that read the settings its own way missed what
// srt reads in them). It accepts only the exact shape Spec.Settings makes,
// and answers its two lists of paths, the denied writes and the hidden
// reads, and which of its two shapes this is: sockets, every Unix socket
// open (allowAllUnixSockets true), or that key left out (Spec.NoSockets).
// No other difference between the two is accepted, and no third shape:
//
//   - Every object holds exactly the keys the builder writes, spelled the
//     same: a key srt knows and the builder does not write (srt 0.0.83's
//     filesystem.disabled, which drops every filesystem rule; its
//     allowGitConfig, credentials, ignoreViolations, the weaker-sandbox
//     switches and the rest of its schema) refuses, and so does one srt
//     does not know.
//   - Every value but the two lists is the builder's own: allowWrite is
//     ["/"], so what the turn may write is told by denyWrite alone.
//   - Every path in the two lists is a plain name, as srt reads one: a
//     string (never srt's {path, literal} entry), absolute, with no "~", no
//     trailing "/", no "//", "/./" or "..", all of which srt rewrites
//     (normalizePathForSandbox), and none of "*", "?", "[" or "]", which
//     make srt read the entry as a pattern (containsGlobChars): a pattern
//     for a path that is not there is dropped on Linux, and "[abc]" is a
//     character class on macOS, so neither covers the folder of that name.
//     Such a path is refused, never escaped (ErrPattern).
//   - On Linux (linuxTools), and only there, srt's own programs are named
//     by plain paths: bwrapPath, socatPath and ripgrep, {"command": path}
//     alone. srt looks up on PATH whichever is not named, in the copy
//     (Tools). Check refuses one inside a copy or a folder of AgentBus's.
func exact(settings []byte) (f fsLists, sockets bool, tools []string, err error) {
	keys := []string{"network", "filesystem", "allowPty"}
	if linuxTools {
		keys = append(keys, "bwrapPath", "socatPath", "ripgrep")
	}
	top, ok := object(settings, keys...)
	if !ok || !is(top["allowPty"], shapeTrue) {
		return fsLists{}, false, nil, ErrUnprotected
	}
	if linuxTools {
		rg, ok := object(top["ripgrep"], "command")
		if !ok {
			return fsLists{}, false, nil, ErrUnprotected
		}
		for _, raw := range []json.RawMessage{top["bwrapPath"], top["socatPath"], rg["command"]} {
			var p string
			if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &p) != nil {
				return fsLists{}, false, nil, ErrUnprotected
			}
			if err := plain(p); err != nil {
				return fsLists{}, false, nil, err
			}
			tools = append(tools, p)
		}
	}
	net, ok := object(top["network"], "deniedDomains", "allowAllUnixSockets", "allowLocalBinding", "allowMachLookup")
	if ok {
		sockets, ok = true, is(net["allowAllUnixSockets"], shapeTrue)
	} else {
		net, ok = object(top["network"], "deniedDomains", "allowLocalBinding", "allowMachLookup")
	}
	if !ok || !is(net["deniedDomains"], shapeDeniedDomains) ||
		!is(net["allowLocalBinding"], shapeTrue) || !is(net["allowMachLookup"], shapeMachLookup) {
		return fsLists{}, false, nil, ErrUnprotected
	}
	fs, ok := object(top["filesystem"], "denyRead", "allowRead", "allowWrite", "denyWrite")
	if !ok {
		return fsLists{}, false, nil, ErrUnprotected
	}
	for _, l := range []struct {
		to  *[]string
		key string
	}{{&f.denyWrite, "denyWrite"}, {&f.denyRead, "denyRead"}, {&f.allowRead, "allowRead"}, {&f.allowWrite, "allowWrite"}} {
		if *l.to, err = plainPaths(fs[l.key]); err != nil {
			return fsLists{}, false, nil, err
		}
	}
	// allowWrite is "/" and then only folders srt binds back writable out of
	// a whole-folder denyRead (Spec.Opened), each also in allowRead.
	if len(f.allowWrite) == 0 || f.allowWrite[0] != "/" {
		return fsLists{}, false, nil, ErrUnprotected
	}
	for _, w := range f.allowWrite[1:] {
		if w == "/" || !slices.Contains(f.allowRead, w) {
			return fsLists{}, false, nil, ErrUnprotected
		}
	}
	return f, sockets, tools, nil
}

// fsLists are the four path lists of a wall's filesystem settings.
type fsLists struct {
	denyWrite, denyRead, allowRead, allowWrite []string
}

// object reads raw as a JSON object holding exactly these keys, each once
// as json.Unmarshal reads it, spelled the same.
func object(raw []byte, keys ...string) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if len(raw) == 0 || raw[0] != '{' || json.Unmarshal(raw, &m) != nil || len(m) != len(keys) {
		return nil, false
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return nil, false
		}
	}
	return m, true
}

// is says raw is this value, byte for byte, as json.Marshal writes it.
func is(raw json.RawMessage, want string) bool {
	return bytes.Equal(raw, []byte(want))
}

// plainPaths reads raw as a list of plain paths (exact).
func plainPaths(raw json.RawMessage) ([]string, error) {
	var list []string
	if len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &list) != nil {
		return nil, ErrUnprotected
	}
	for _, p := range list {
		if err := plain(p); err != nil {
			return nil, err
		}
	}
	return list, nil
}

// plain says p is a path srt reads as the name it is (exact).
func plain(p string) error {
	if strings.ContainsAny(p, "*?[]") {
		return ErrPattern
	}
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return ErrUnprotected
	}
	return nil
}
