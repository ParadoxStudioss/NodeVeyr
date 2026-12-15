package fxserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
)

const installReserve = 512 << 20

type Receipt struct {
	Pin          Pin    `json:"pin"`
	Source       string `json:"source"`
	Publisher    string `json:"publisher"`
	Verification string `json:"verification"`
	Bytes        int64  `json:"bytes"`
}

type Runtime struct {
	Directory string  `json:"-"`
	Receipt   Receipt `json:"artifact"`
}

func storeDirectory(data string) string { return filepath.Join(data, "runtime", "fxserver") }

func Install(ctx context.Context, data string, pin Pin, report func(string, int64)) (Runtime, error) {
	return install(ctx, data, pin, publicClient(nil), checkStorage, report)
}

func install(ctx context.Context, data string, pin Pin, client *http.Client, reserve func(string) error, report func(string, int64)) (Runtime, error) {
	if err := pin.validate(); err != nil {
		return Runtime{}, err
	}
	store := storeDirectory(data)
	if err := verifyStore(data, store, true); err != nil {
		return Runtime{}, err
	}
	if active, err := Active(data); err == nil && active.Receipt.Pin.Build == pin.Build && active.Receipt.Pin.SHA256 == pin.SHA256 {
		if report != nil {
			report("installed", active.Receipt.Bytes)
		}
		return active, nil
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Runtime{}, err
	}
	name := releaseName(pin)
	destination := filepath.Join(store, name)
	installed, err := loadRuntime(destination)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Runtime{}, err
	}
	if err != nil {
		if _, existing := os.Lstat(destination); !errors.Is(existing, fs.ErrNotExist) {
			return Runtime{}, errors.New("existing FXServer release has no usable receipt")
		}
		if err := reserve(store); err != nil {
			return Runtime{}, err
		}
		installed, err = stageRelease(ctx, store, destination, client, pin, report)
		if err != nil {
			return Runtime{}, err
		}
	}
	if installed.Receipt.Pin.Build != pin.Build || installed.Receipt.Pin.SHA256 != pin.SHA256 {
		return Runtime{}, errors.New("installed FXServer release differs from the requested pin")
	}
	if err := ctx.Err(); err != nil {
		return Runtime{}, err
	}
	if err := writePointer(store, installed.Receipt); err != nil {
		return Runtime{}, err
	}
	if report != nil {
		report("activated", installed.Receipt.Bytes)
	}
	return installed, nil
}

func Active(data string) (Runtime, error) {
	store := storeDirectory(data)
	if err := verifyStore(data, store, false); err != nil {
		return Runtime{}, err
	}
	receipt, err := loadReceipt(filepath.Join(store, "active.json"))
	if err != nil {
		return Runtime{}, err
	}
	runtime, err := loadRuntime(filepath.Join(store, releaseName(receipt.Pin)))
	if err != nil {
		return Runtime{}, fmt.Errorf("active FXServer release is unavailable: %v", err)
	}
	if runtime.Receipt != receipt {
		return Runtime{}, errors.New("active FXServer receipt differs from the installed release")
	}
	return runtime, nil
}

func releaseName(pin Pin) string { return fmt.Sprintf("%d-%s", pin.Build, pin.SHA256) }

func verifyStore(data, store string, create bool) error {
	for _, directory := range []string{filepath.Join(data, "runtime"), store} {
		if create {
			if err := os.Mkdir(directory, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
		}
		info, err := os.Lstat(directory)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode().Perm()&0o077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return errors.New("FXServer runtime store needs workload-owned private directories")
		}
	}
	return nil
}

func checkStorage(directory string) error {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(directory, &stat); err != nil {
		return err
	}
	if stat.Bavail*uint64(stat.Bsize) < installReserve {
		return errors.New("insufficient space to stage an FXServer release")
	}
	return nil
}

func stageRelease(ctx context.Context, store, destination string, client *http.Client, pin Pin, report func(string, int64)) (Runtime, error) {
	if report != nil {
		report("resolving", 0)
	}
	address, err := resolveArtifact(ctx, client, pin)
	if err != nil {
		return Runtime{}, err
	}
	stage, err := os.MkdirTemp(store, ".install-")
	if err != nil {
		return Runtime{}, err
	}
	defer os.RemoveAll(stage)
	archive := filepath.Join(stage, "fx.tar.xz")
	if report != nil {
		report("downloading", 0)
	}
	size, err := downloadPinned(ctx, client, address, archive, pin.SHA256, maxCompressedBytes)
	if err != nil {
		return Runtime{}, err
	}
	if report != nil {
		report("extracting", size)
	}
	tree := filepath.Join(stage, "tree")
	if err := os.Mkdir(tree, 0o700); err != nil {
		return Runtime{}, err
	}
	if err := extractLegacy(ctx, archive, tree); err != nil {
		return Runtime{}, err
	}
	if err := validateLayout(tree); err != nil {
		return Runtime{}, err
	}
	receipt := Receipt{Pin: pin, Source: address, Publisher: legacyPublisher, Verification: "approved_sha256", Bytes: size}
	if err := writeReceipt(filepath.Join(tree, "receipt.json"), receipt); err != nil {
		return Runtime{}, err
	}
	if err := filepath.WalkDir(tree, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.IsDir() {
			return err
		}
		return syncDirectory(path)
	}); err != nil {
		return Runtime{}, err
	}
	if err := ctx.Err(); err != nil {
		return Runtime{}, err
	}
	if err := os.Rename(tree, destination); err != nil {
		return Runtime{}, err
	}
	if err := syncDirectory(store); err != nil {
		return Runtime{}, err
	}
	return Runtime{Directory: destination, Receipt: receipt}, nil
}

func downloadPinned(ctx context.Context, client *http.Client, address, filename, digest string, limit int64) (int64, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return 0, err
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.ContentLength > limit {
		return 0, fmt.Errorf("unexpected pinned download response HTTP %d", response.StatusCode)
	}
	file, err := os.OpenFile(filename, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	hash := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(file, hash), io.LimitReader(response.Body, limit+1))
	closeErr := file.Close()
	if copyErr != nil || closeErr != nil {
		return 0, errors.Join(copyErr, closeErr)
	}
	if n == 0 || n > limit || response.ContentLength >= 0 && n != response.ContentLength {
		return 0, errors.New("pinned download was empty, incomplete or exceeded its byte limit")
	}
	if hex.EncodeToString(hash.Sum(nil)) != digest {
		return 0, errors.New("download does not match the approved SHA-256")
	}
	return n, nil
}

func loadRuntime(directory string) (Runtime, error) {
	info, err := os.Lstat(directory)
	if err != nil {
		return Runtime{}, err
	}
	if !info.IsDir() {
		return Runtime{}, errors.New("FXServer release directory is invalid")
	}
	receipt, err := loadReceipt(filepath.Join(directory, "receipt.json"))
	if err != nil {
		return Runtime{}, err
	}
	if filepath.Base(directory) != releaseName(receipt.Pin) {
		return Runtime{}, errors.New("FXServer receipt does not identify its release directory")
	}
	if err := validateLayout(directory); err != nil {
		return Runtime{}, err
	}
	return Runtime{Directory: directory, Receipt: receipt}, nil
}

func validateLayout(directory string) error {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, file := range []string{"alpine/opt/cfx-server/FXServer", "alpine/opt/cfx-server/ld-musl-x86_64.so.1"} {
		info, err := root.Lstat(file)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&0o100 == 0 {
			return errors.New("Legacy FXServer binary or loader is missing")
		}
	}
	for _, dir := range []string{"alpine/opt/cfx-server/citizen", "alpine/usr/lib", "alpine/lib"} {
		info, err := root.Lstat(dir)
		if err != nil || !info.IsDir() {
			return errors.New("Legacy FXServer runtime directories are incomplete")
		}
	}
	return nil
}

func loadReceipt(filename string) (Receipt, error) {
	var receipt Receipt
	info, err := os.Lstat(filename)
	if err != nil {
		return receipt, err
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 {
		return receipt, errors.New("FXServer receipt is invalid")
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		return receipt, err
	}
	if err := json.Unmarshal(data, &receipt); err != nil {
		return receipt, err
	}
	return receipt, receipt.Pin.validate()
}

func writeReceipt(filename string, receipt Receipt) error {
	file, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := json.NewEncoder(file).Encode(receipt); err != nil {
		return err
	}
	return file.Sync()
}

func writePointer(store string, receipt Receipt) error {
	file, err := os.CreateTemp(store, ".active-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	encodeErr := json.NewEncoder(file).Encode(receipt)
	syncErr := file.Sync()
	if err := errors.Join(encodeErr, syncErr, file.Close()); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), filepath.Join(store, "active.json")); err != nil {
		return err
	}
	return syncDirectory(store)
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
