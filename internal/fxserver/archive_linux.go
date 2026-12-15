package fxserver

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/ulikunitz/xz"
)

const (
	maxDirectoryEntries = 4096
	maxExtractedBytes   = 384 << 20
	maxFileBytes        = 192 << 20
	xzDictionaryLimit   = 64 << 20
)

type archiveLink struct{ name, target string }

type cancellableReader struct {
	ctx    context.Context
	source io.Reader
}

func (r cancellableReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.source.Read(p)
}

func extractLegacy(ctx context.Context, archive, destination string) error {
	file, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer file.Close()
	reader, err := (xz.ReaderConfig{DictCap: xzDictionaryLimit, SingleStream: true}).NewReader(cancellableReader{ctx, file})
	if err != nil {
		return fmt.Errorf("open Legacy XZ archive: %w", err)
	}
	return extractArchive(ctx, reader, destination)
}

func extractArchive(ctx context.Context, source io.Reader, destination string) error {
	root, err := os.OpenRoot(destination)
	if err != nil {
		return err
	}
	defer root.Close()
	limited := &io.LimitedReader{R: cancellableReader{ctx, source}, N: maxExtractedBytes + 1}
	archive := tar.NewReader(limited)
	seen := make(map[string]bool)
	var links []archiveLink
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		entry, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read Legacy archive: %w", err)
		}
		name := strings.TrimSuffix(entry.Name, "/")
		if !fs.ValidPath(name) || strings.ContainsAny(name, "\\:\x00\r\n") || name != path.Clean(name) ||
			(name != "run.sh" && name != "alpine" && !strings.HasPrefix(name, "alpine/")) ||
			seen[name] || len(seen) == maxDirectoryEntries || entry.Size < 0 || entry.Size > maxFileBytes {
			return errors.New("unsafe, duplicate or oversized Legacy archive member")
		}
		seen[name] = true
		if err := root.MkdirAll(path.Dir(name), 0o700); err != nil {
			return err
		}
		switch entry.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, 0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := extractFile(root, name, entry.FileInfo().Mode(), entry.Size, archive); err != nil {
				return err
			}
		case tar.TypeSymlink:
			target, err := confinedLink(name, entry.Linkname)
			if err != nil {
				return err
			}
			links = append(links, archiveLink{name, target})
		default:
			return errors.New("unsupported Legacy archive member type")
		}
	}
	// Consume the XZ footer and any tar padding so decompression errors cannot be hidden after tar EOF.
	if _, err := io.Copy(io.Discard, limited); err != nil {
		return err
	}
	if limited.N == 0 {
		return errors.New("Legacy archive exceeds expanded size limit")
	}
	for _, link := range links {
		if err := root.Symlink(link.target, link.name); err != nil {
			return err
		}
	}
	return nil
}

func extractFile(root *os.Root, name string, mode fs.FileMode, size int64, source io.Reader) error {
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := io.CopyN(file, source, size); err != nil {
		return err
	}
	if err := file.Chmod(0o400 | (mode & 0o100)); err != nil {
		return err
	}
	return file.Sync()
}

func confinedLink(name, link string) (string, error) {
	if link == "" || strings.ContainsAny(link, "\\:\x00\r\n") || !strings.HasPrefix(name, "alpine/") {
		return "", errors.New("unsafe Legacy archive link")
	}
	parent := path.Dir(name)
	target := path.Join(parent, link)
	if path.IsAbs(link) {
		target = path.Join("alpine", strings.TrimPrefix(path.Clean(link), "/"))
	}
	if target != "alpine" && !strings.HasPrefix(target, "alpine/") {
		return "", errors.New("Legacy archive link escapes the Alpine tree")
	}
	return filepath.Rel(parent, target)
}
