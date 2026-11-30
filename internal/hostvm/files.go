// Host runtime paths, control records and file identity checks.
package hostvm

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type Object = map[string]any

type Profile struct {
	OwnerKind      string
	TimeoutSeconds int
}

var ScanProfile = Profile{"scan", 300}
var UpdateProfile = Profile{"update", 600}

const RawBytes int64 = 4294967296
const RequestLimit int64 = 16384
const ControlLimit int64 = 65536
const ReportLimit int64 = 32 << 20

type Runtime struct{ Root, VM, NativeBinary, NativeSource, State, Executable string }

// New opens the canonical workspace and resolves host runtime paths.
func New(root string) (*Runtime, error) {
	canonical, err := filepath.EvalSymlinks(root)
	if err != nil || !filepath.IsAbs(root) || canonical != root || filepath.Clean(root) != root {
		return nil, Error("RUNTIME_WORKSPACE_INVALID")
	}
	if _, err = Owned(root, unix.S_IFDIR, 0700); err != nil {
		return nil, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return nil, err
	}
	return &Runtime{Root: root, VM: filepath.Join(root, "experiments/vm"), NativeBinary: filepath.Join(root, "experiments/host/.build/integrated-watchdog"), NativeSource: filepath.Join(root, "experiments/host/integrated_watchdog.m"), State: filepath.Join(home, "Library/Application Support/FileGate/verification/experiments/host/.build"), Executable: executable}, nil
}

// Error constructs an error from its reason code.
func Error(code string) error { return errors.New(code) }

// Str returns a string field or its zero value.
func Str(m Object, k string) string { v, _ := m[k].(string); return v }

// Bool returns a boolean field or its zero value.
func Bool(m Object, k string) bool { v, _ := m[k].(bool); return v }

// Map returns an object field if present.
func Map(m Object, k string) Object { v, _ := m[k].(map[string]any); return v }

// List returns a JSON array field if present.
func List(m Object, k string) []any { v, _ := m[k].([]any); return v }

// Num converts a supported integral value to int64.
func Num(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		i, e := n.Int64()
		return i, e == nil
	case int:
		return int64(n), true
	case int64:
		return n, true
	case uint64:
		if n <= 1<<63-1 {
			return int64(n), true
		}
	case float64:
		if n == float64(int64(n)) {
			return int64(n), true
		}
	}
	return 0, false
}

// Int returns the integer field or the invalid-value sentinel.
func Int(m Object, k string) int64 {
	v, ok := Num(m[k])
	if !ok {
		return -1
	}
	return v
}

// Uint reads a nonnegative integer field.
func Uint(m Object, k string) (uint64, bool) {
	switch n := m[k].(type) {
	case json.Number:
		v, e := strconv.ParseUint(string(n), 10, 64)
		return v, e == nil
	case uint64:
		return n, true
	default:
		v, ok := Num(n)
		return uint64(v), ok && v >= 0
	}
}

// Fields checks the exact set of object keys.
func Fields(m Object, names ...string) bool {
	if m == nil || len(m) != len(names) {
		return false
	}
	for _, n := range names {
		if _, ok := m[n]; !ok {
			return false
		}
	}
	return true
}

// Equal compares canonical JSON representations.
func Equal(a, b any) bool {
	x, e := Canonical(a)
	y, f := Canonical(b)
	return e == nil && f == nil && bytes.Equal(x, y)
}

// Clone copies the object through its JSON representation.
func Clone(m Object) Object { body, _ := Canonical(m); v, _ := Decode(body); return v }

// Canonical encodes JSON without a trailing newline or HTML escaping.
func Canonical(value any) ([]byte, error) {
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	if err := e.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(out.Bytes(), []byte{'\n'}), nil
}

// Encoded encodes a newline-terminated JSON record.
func Encoded(value any) ([]byte, error) {
	b, e := Canonical(value)
	if e != nil {
		return nil, e
	}
	return append(b, '\n'), nil
}

// Decode decodes one structured record while checking nesting and keys.
func Decode(body []byte) (Object, error) {
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var value func(int) (any, error)
	// Decode the next JSON value within the nesting bound.
	value = func(depth int) (any, error) {
		if depth > 64 {
			return nil, Error("JSON_DEPTH_LIMIT")
		}
		token, e := d.Token()
		if e != nil {
			return nil, e
		}
		if delim, ok := token.(json.Delim); ok {
			switch delim {
			case '{':
				m := Object{}
				for d.More() {
					k, e := d.Token()
					if e != nil {
						return nil, e
					}
					key, ok := k.(string)
					if !ok {
						return nil, Error("JSON_FIELD_INVALID")
					}
					if _, ok = m[key]; ok {
						return nil, Error("DUPLICATE_JSON_FIELD")
					}
					v, e := value(depth + 1)
					if e != nil {
						return nil, e
					}
					m[key] = v
				}
				end, e := d.Token()
				if e != nil || end != json.Delim('}') {
					return nil, Error("JSON_OBJECT_INVALID")
				}
				return m, nil
			case '[':
				a := []any{}
				for d.More() {
					v, e := value(depth + 1)
					if e != nil {
						return nil, e
					}
					a = append(a, v)
				}
				end, e := d.Token()
				if e != nil || end != json.Delim(']') {
					return nil, Error("JSON_ARRAY_INVALID")
				}
				return a, nil
			default:
				return nil, Error("JSON_DELIMITER_INVALID")
			}
		}
		return token, nil
	}
	v, e := value(0)
	if e != nil {
		return nil, e
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, Error("JSON_TRAILING_DATA")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, Error("JSON_OBJECT_REQUIRED")
	}
	return m, nil
}

// HashBytes returns the SHA-256 of the bytes.
func HashBytes(body []byte) string { sum := sha256.Sum256(body); return hex.EncodeToString(sum[:]) }

// HashFile computes the SHA-256 of a file.
func HashFile(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return "", e
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Owned checks file type, ownership and permissions.
func Owned(path string, kind uint32, mode uint32) (unix.Stat_t, error) {
	var s unix.Stat_t
	e := unix.Lstat(path, &s)
	if e != nil {
		return s, e
	}
	if s.Uid != uint32(os.Getuid()) || uint32(s.Mode)&unix.S_IFMT != kind || uint32(s.Mode)&07777 != mode {
		return s, Error("OWNED_PATH_INVALID")
	}
	return s, nil
}

// SameIdentity compares the recorded file identities.
func SameIdentity(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Size == b.Size && a.Mtim == b.Mtim
}

type fileReadMode uint8

const (
	controlFile fileReadMode = iota
	assetFile
	appendOnlyLog
)

// ReadBytes reads an owned file with a size bound.
func ReadBytes(path string, maximum int64) ([]byte, error) {
	return readOwnedBytes(path, maximum, controlFile)
}

// ReadAsset reads and decodes a bounded asset record.
func ReadAsset(path string, maximum int64) (Object, []byte, error) {
	return readObject(path, maximum, assetFile)
}

// readOwnedBytes checks file ownership and size, reading only the bytes present at open for an append-only log.
func readOwnedBytes(path string, maximum int64, mode fileReadMode) ([]byte, error) {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var before, after, current unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != uint32(os.Getuid()) || before.Size < 0 || before.Size > maximum {
		return nil, Error("CONTROL_FILE_INVALID")
	}
	permissions := before.Mode & 07777
	if permissions != 0600 && (mode != assetFile || permissions != 0644 && permissions != 0444) {
		return nil, Error("CONTROL_FILE_INVALID")
	}
	limit, same := maximum+1, SameIdentity
	if mode == appendOnlyLog {
		limit, same = before.Size, appendedOnly
	}
	body, e := io.ReadAll(io.LimitReader(f, limit))
	if e != nil {
		return nil, e
	}
	if unix.Fstat(fd, &after) != nil || unix.Lstat(path, &current) != nil || int64(len(body)) != before.Size || !same(before, after) || !same(after, current) {
		return nil, Error("CONTROL_FILE_CHANGED")
	}
	return body, nil
}

// appendedOnly accepts the same file if it grew or its size and modification time stayed equal.
func appendedOnly(earlier, later unix.Stat_t) bool {
	return earlier.Dev == later.Dev && earlier.Ino == later.Ino && (later.Size > earlier.Size || later.Size == earlier.Size && later.Mtim == earlier.Mtim)
}

// Read reads a control object and its original bytes.
func Read(path string, maximum int64) (Object, []byte, error) {
	return readObject(path, maximum, controlFile)
}

// readObject decodes the object after checking its file's identity and size.
func readObject(path string, maximum int64, mode fileReadMode) (Object, []byte, error) {
	b, e := readOwnedBytes(path, maximum, mode)
	if e != nil {
		return nil, nil, e
	}
	v, e := Decode(b)
	return v, b, e
}

// SyncDirectory flushes the directory's metadata.
func SyncDirectory(path string) error {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	return unix.Fsync(fd)
}

// create creates and syncs a new file exclusively.
func create(path string, body []byte, mode uint32) error {
	fd, e := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), path)
	n, e := f.Write(body)
	if e == nil && n != len(body) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Sync()
	}
	c := f.Close()
	if e != nil {
		return e
	}
	return c
}

// WriteNew publishes a new control record and returns its digest.
func WriteNew(path string, value any) (string, error) {
	body, e := Encoded(value)
	if e != nil {
		return "", e
	}
	pending := path + ".pending"
	if e = create(pending, body, 0600); e != nil {
		return "", e
	}
	if e = os.Link(pending, path); e != nil {
		return "", e
	}
	if e = SyncDirectory(filepath.Dir(path)); e != nil {
		return "", e
	}
	if e = os.Remove(pending); e != nil {
		return "", e
	}
	if e = SyncDirectory(filepath.Dir(path)); e != nil {
		return "", e
	}
	return HashBytes(body), nil
}

// WriteOnce reuses an identical record or publishes it once.
func WriteOnce(path string, value any) (string, error) {
	if _, e := os.Lstat(path); e == nil {
		current, b, e := Read(path, 16<<20)
		if e != nil {
			return "", e
		}
		if !Equal(current, value) {
			return "", Error("RECOVERY_RECORD_CHANGED")
		}
		if e = SyncDirectory(filepath.Dir(path)); e != nil {
			return "", e
		}
		return HashBytes(b), nil
	} else if !os.IsNotExist(e) {
		return "", e
	}
	if _, e := os.Lstat(path + ".pending"); e == nil {
		if _, e = ReadBytes(path+".pending", 16<<20); e != nil {
			return "", e
		}
		if e = os.Remove(path + ".pending"); e != nil {
			return "", e
		}
		if e = SyncDirectory(filepath.Dir(path)); e != nil {
			return "", e
		}
	} else if !os.IsNotExist(e) {
		return "", e
	}
	return WriteNew(path, value)
}

// SaveCopy stores a copy while checking that prior bytes agree.
func SaveCopy(path string, body []byte) error {
	existing, e := ReadBytes(path, int64(len(body)))
	if e == nil {
		if bytes.Equal(existing, body) {
			return nil
		}
		if !bytes.HasPrefix(body, existing) {
			return Error("NATIVE_PROOF_COPY_CHANGED")
		}
		var before unix.Stat_t
		if e = unix.Lstat(path, &before); e != nil {
			return e
		}
		fd, e := unix.Open(path, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return e
		}
		f := os.NewFile(uintptr(fd), path)
		defer f.Close()
		var now unix.Stat_t
		if unix.Fstat(fd, &now) != nil || !SameIdentity(before, now) {
			return Error("NATIVE_PROOF_COPY_CHANGED")
		}
		if e = f.Truncate(0); e != nil {
			return e
		}
		if _, e = f.Write(body); e != nil {
			return e
		}
		return f.Sync()
	}
	if !os.IsNotExist(e) {
		return e
	}
	return create(path, body, 0600)
}

// RandomPath chooses a random temporary path with the given prefix.
func RandomPath(prefix string) (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", e
	}
	return filepath.Join("/private/tmp", prefix+hex.EncodeToString(b[:])), nil
}

// Binding extracts the fields that bind evidence to a scan attempt.
func Binding(req Object) Object {
	return Object{"schema": 1, "job_id": req["job_id"], "attempt_id": req["attempt_id"], "input_sha256": req["expected_sha256"], "byte_size": req["byte_size"]}
}

// Bound checks that evidence belongs to the supplied request.
func Bound(value, req Object) error {
	for k, v := range Binding(req) {
		if !Equal(value[k], v) {
			return Error("RECOVERY_REQUEST_MISMATCH")
		}
	}
	return nil
}

// Merge combines both objects with the second taking precedence.
func Merge(a, b Object) Object {
	m := Object{}
	for k, v := range a {
		m[k] = v
	}
	for k, v := range b {
		m[k] = v
	}
	return m
}

// DigestControl hashes the validated control record bytes.
func DigestControl(path string, limit int64) (string, error) {
	_, b, e := Read(path, limit)
	if e != nil {
		return "", e
	}
	return HashBytes(b), nil
}

// Strings reads a list of strings without coercing its elements.
func Strings(value any) ([]string, bool) {
	switch a := value.(type) {
	case []string:
		return a, true
	case []any:
		r := make([]string, len(a))
		for i, v := range a {
			var ok bool
			r[i], ok = v.(string)
			if !ok || strings.ContainsRune(r[i], 0) {
				return nil, false
			}
		}
		return r, true
	}
	return nil, false
}

// DirectoryIdentity encodes the identifying fields of a directory.
func DirectoryIdentity(s unix.Stat_t) Object { return Object{"device": uint64(s.Dev), "inode": s.Ino} }

// SameDirectory compares a directory against the recorded identity.
func SameDirectory(s unix.Stat_t, m Object) bool {
	dev, ok := Uint(m, "device")
	ino, ok2 := Uint(m, "inode")
	return ok && ok2 && uint64(s.Dev) == dev && s.Ino == ino
}

// missing tests whether the path is absent.
func missing(path string) bool { _, e := os.Lstat(path); return os.IsNotExist(e) }
