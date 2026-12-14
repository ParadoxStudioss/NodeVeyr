package bootstrap

import (
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"
)

const DataFormat = 1

var uuidPattern = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\n$")

type Failure struct {
	Code    string
	Message string
}

func (f Failure) Error() string { return f.Message }

type Instance struct {
	ID   string
	Root string
	lock *os.File
}

func (i *Instance) Close() error { return i.lock.Close() }

func Open(dataPath, timezone string, minFreeBytes uint64) (*Instance, error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return nil, Failure{"WRONG_ARCHITECTURE", "Use the Linux amd64 package."}
	}
	uid := os.Geteuid()
	if uid == 0 {
		return nil, Failure{"ROOT_USER", "Run NodeVeyr under a dedicated non-root UID."}
	}
	if timezone == "" || timezone == "Local" {
		return nil, Failure{"TIMEZONE_INVALID", "Set TZ to UTC or a valid IANA timezone."}
	}
	if _, err := time.LoadLocation(timezone); err != nil {
		return nil, Failure{"TIMEZONE_INVALID", "Set TZ to UTC or a valid IANA timezone."}
	}
	certificates, err := x509.SystemCertPool()
	if err != nil || len(certificates.Subjects()) == 0 {
		return nil, Failure{"CA_UNAVAILABLE", "Install a trusted CA bundle in the runtime image."}
	}
	if !filepath.IsAbs(dataPath) || filepath.Clean(dataPath) != dataPath || dataPath == "/" {
		return nil, Failure{"DATA_ROOT_INVALID", "Set an absolute dedicated data directory."}
	}
	canonical, err := filepath.EvalSymlinks(dataPath)
	if err != nil || canonical != dataPath {
		return nil, Failure{"DATA_ROOT_INVALID", "Mount an existing, canonical data directory without symlink components."}
	}
	if !safeDirectory(dataPath, uid) {
		return nil, Failure{"DATA_ROOT_INVALID", "Give the workload UID ownership of the data directory and remove shared write permissions."}
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dataPath, &fs); err != nil {
		return nil, Failure{"DATA_ROOT_INVALID", "Verify that the mounted data directory is accessible."}
	}
	if fs.Flags&1 != 0 {
		return nil, Failure{"DATA_READ_ONLY", "Mount a writable NodeVeyr data volume."}
	}
	if minFreeBytes > 0 && fs.Bavail < 1+(minFreeBytes-1)/uint64(fs.Bsize) {
		return nil, Failure{"DATA_SPACE_LOW", "Free reserved space on the data volume before starting."}
	}
	for _, name := range []string{"state", "run"} {
		path := filepath.Join(dataPath, name)
		if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, Failure{"DATA_NOT_WRITABLE", "Give the workload UID write access to the data volume."}
		}
		if !safeDirectory(path, uid) {
			return nil, Failure{"DATA_ROOT_INVALID", "Check the ownership and permissions of the state and run directories."}
		}
	}
	lockPath := filepath.Join(dataPath, "state", "instance.lock")
	fd, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_RDWR, 0o600)
	if err != nil {
		return nil, Failure{"DATA_NOT_WRITABLE", "Check access to the instance lock in the state directory."}
	}
	lock := os.NewFile(uintptr(fd), lockPath)
	info, err := lock.Stat()
	if err != nil || !ownedRegular(info, uid) {
		lock.Close()
		return nil, Failure{"DATA_ROOT_INVALID", "Check the ownership and permissions of the instance lock."}
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, Failure{"INSTANCE_LOCKED", "Check for another NodeVeyr process using this data volume."}
	}
	id, err := openIdentity(filepath.Join(dataPath, "state"), uid)
	if err != nil {
		lock.Close()
		return nil, err
	}
	return &Instance{ID: id, Root: dataPath, lock: lock}, nil
}

func safeDirectory(path string, uid int) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode().Perm()&0o022 == 0 && int(info.Sys().(*syscall.Stat_t).Uid) == uid
}

func ownedRegular(info os.FileInfo, uid int) bool {
	return info != nil && info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0 &&
		int(info.Sys().(*syscall.Stat_t).Uid) == uid && info.Sys().(*syscall.Stat_t).Nlink == 1
}

func openIdentity(state string, uid int) (string, error) {
	path := filepath.Join(state, "instance-id")
	fd, err := syscall.Open(path, syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_RDONLY, 0)
	if err == nil {
		file := os.NewFile(uintptr(fd), path)
		defer file.Close()
		info, infoErr := file.Stat()
		data, readErr := io.ReadAll(io.LimitReader(file, 38))
		if infoErr != nil || !ownedRegular(info, uid) || readErr != nil || !uuidPattern.Match(data) {
			return "", Failure{"IDENTITY_INVALID", "Restore the existing instance identity from a trusted copy."}
		}
		// If creation was interrupted after rename, flush the directory before reuse.
		if syncDirectory(state) != nil {
			return "", Failure{"IDENTITY_PERSISTENCE", "Check that the data volume supports durable identity writes."}
		}
		return strings.TrimSuffix(string(data), "\n"), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", Failure{"IDENTITY_INVALID", "Restore safe access to the existing instance identity."}
	}

	var raw [16]byte
	rand.Read(raw[:])
	raw[6] = (raw[6] & 15) | 64
	raw[8] = (raw[8] & 63) | 128
	id := fmt.Sprintf("%x-%x-%x-%x-%x", raw[:4], raw[4:6], raw[6:8], raw[8:10], raw[10:])
	if err := persistIdentity(state, path, id); err != nil {
		return "", Failure{"IDENTITY_PERSISTENCE", "Check that the data volume supports durable identity writes."}
	}
	return id, nil
}

func persistIdentity(state, path, id string) error {
	file, err := os.CreateTemp(state, ".instance-id-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = fmt.Fprintln(file, id); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err = errors.Join(err, closeErr); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	return syncDirectory(state)
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
