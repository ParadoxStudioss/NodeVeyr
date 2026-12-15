package fxserver

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const (
	recipeCommit     = "5d7f7b36afa01a4277216d857938a07c79f96c31"
	serverDataCommit = "bb4991a608977650e59c647961dcf39d7ea98599"
	serverDataDigest = "8aca4801b6860e3dd3cf951720836c485eb7f26c82f7e0b81378c16abc968f3c"
	serverDataURL    = "https://codeload.github.com/citizenfx/cfx-server-data/tar.gz/" + serverDataCommit
)

var vanillaResources = []string{
	"[managers]/mapmanager", "[managers]/spawnmanager", "[gamemodes]/basic-gamemode", "[gamemodes]/[maps]/fivem-map-skater",
}

func materializeRecipe(ctx context.Context, data string, runtime Runtime) (string, error) {
	destination := filepath.Join(data, "server-data")
	if _, err := os.Lstat(destination); err == nil {
		return destination, validateRecipe(destination, runtime)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	stage, err := os.MkdirTemp(data, ".server-data-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stage)
	archiveFile := filepath.Join(stage, "recipe.tar.gz")
	client := &http.Client{Timeout: time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("unexpected recipe redirect") }}
	if _, err := downloadPinned(ctx, client, serverDataURL, archiveFile, serverDataDigest, 4<<20); err != nil {
		return "", err
	}
	tree := filepath.Join(stage, "tree")
	if err := os.Mkdir(tree, 0o700); err != nil {
		return "", err
	}
	if err := extractRecipe(ctx, archiveFile, tree); err != nil {
		return "", err
	}
	if err := validateRecipe(tree, runtime); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(tree, ".nodeveyr-recipe"), []byte(recipeCommit+"\n"+serverDataCommit+"\n"+serverDataDigest+"\n"), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tree, destination); err != nil {
		return "", err
	}
	return destination, syncDirectory(data)
}

func extractRecipe(ctx context.Context, file, tree string) error {
	archive, err := os.Open(file)
	if err != nil {
		return err
	}
	defer archive.Close()
	decoder, err := gzip.NewReader(cancellableReader{ctx, archive})
	if err != nil {
		return err
	}
	defer decoder.Close()
	lim := &io.LimitedReader{R: decoder, N: 8 << 20}
	reader := tar.NewReader(lim)
	root, err := os.OpenRoot(tree)
	if err != nil {
		return err
	}
	defer root.Close()
	prefix := "cfx-server-data-" + serverDataCommit + "/resources/"
	for {
		member, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		relative, found := strings.CutPrefix(strings.TrimSuffix(member.Name, "/"), prefix)
		if !found {
			continue
		}
		if !fs.ValidPath(relative) || strings.ContainsAny(relative, "\\:\r\n") {
			return errors.New("invalid vanilla resource path")
		}
		allowed := false
		for _, resource := range vanillaResources {
			if strings.HasPrefix(relative, resource+"/") {
				allowed = true
				break
			}
		}
		if !allowed || member.Typeflag == tar.TypeDir {
			continue
		}
		if member.Typeflag != tar.TypeReg || member.Size < 0 || member.Size > 2<<20 {
			return errors.New("invalid vanilla resource file")
		}
		destination := path.Join("resources", relative)
		if err := root.MkdirAll(path.Dir(destination), 0o700); err != nil {
			return err
		}
		if err := extractFile(root, destination, 0o600, member.Size, reader); err != nil {
			return err
		}
	}
	if _, err := io.Copy(io.Discard, lim); err != nil {
		return err
	}
	if lim.N == 0 {
		return errors.New("vanilla resource archive exceeds its expanded byte limit")
	}
	return nil
}

func validateRecipe(directory string, runtime Runtime) error {
	if err := ownedDirectory(directory); err != nil {
		return err
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, resource := range vanillaResources {
		info, err := root.Lstat(path.Join("resources", resource, "fxmanifest.lua"))
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("required vanilla resource is missing: %s", path.Base(resource))
		}
	}
	chat := filepath.Join(runtime.Directory, "alpine/opt/cfx-server/citizen/system_resources/chat/fxmanifest.lua")
	if info, err := os.Lstat(chat); err != nil || !info.Mode().IsRegular() {
		return errors.New("required system chat resource is missing")
	}
	return nil
}
