package fxserver

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
)

type ConfigPreview struct {
	Files      []string   `json:"files"`
	Allocation Allocation `json:"allocation"`
	MaxClients int        `json:"maxClients,omitempty"`
	GameBuild  int        `json:"gameBuild,omitempty"`
	Resources  []string   `json:"resources,omitempty"`
}

// PreviewImport reads a copy of an existing configuration and reports recognized fields without applying them.
func PreviewImport(directory, entry string) (ConfigPreview, error) {
	return previewConfig(directory, entry, false)
}

func previewConfig(directory, entry string, ownerOnly bool) (ConfigPreview, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return ConfigPreview{}, err
	}
	defer root.Close()
	var preview ConfigPreview
	if err := preview.read(root, entry, ownerOnly); err != nil {
		return ConfigPreview{}, err
	}
	if !ownerOnly {
		if _, err := preview.Allocation.address(); err != nil {
			return ConfigPreview{}, err
		}
	}
	return preview, nil
}

func (p *ConfigPreview) read(root *os.Root, name string, ownerOnly bool) error {
	if !fs.ValidPath(name) || !strings.HasSuffix(name, ".cfg") || strings.ContainsAny(name, "\\:\r\n") || len(p.Files) >= 16 {
		return errors.New("unsupported configuration include path or include limit exceeded")
	}
	for _, seen := range p.Files {
		if seen == name {
			return errors.New("duplicate or cyclic configuration include")
		}
	}
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<10 {
		return errors.New("missing or oversized configuration include")
	}
	file, err := root.Open(name)
	if err != nil {
		return err
	}
	defer file.Close()
	p.Files = append(p.Files, name)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 512), 4096)
	for line := 1; scanner.Scan(); line++ {
		fields, err := configFields(scanner.Text())
		if err == nil && len(fields) > 0 {
			err = p.add(root, fields, ownerOnly)
		}
		if err != nil {
			return fmt.Errorf("configuration file %d line %d: %w", len(p.Files), line, err)
		}
	}
	return scanner.Err()
}

func (p *ConfigPreview) add(root *os.Root, fields []string, ownerOnly bool) error {
	command := strings.ToLower(fields[0])
	if command == "sv_licensekey" || (command == "set" && len(fields) > 1 && strings.EqualFold(fields[1], "sv_licensekey")) {
		return errors.New("the game license belongs in protected setup")
	}
	if len(fields) < 2 {
		return errors.New("configuration command is missing its arguments")
	}
	if command == "sv_maxclients" || command == "sv_enforcegamebuild" {
		value, err := strconv.Atoi(fields[1])
		if err != nil || len(fields) != 2 || value < 1 {
			return errors.New("invalid owner configuration value")
		}
		if command == "sv_maxclients" && value <= 2048 && p.MaxClients == 0 {
			p.MaxClients = value
			return nil
		}
		if command == "sv_enforcegamebuild" && value <= 100000 && p.GameBuild == 0 {
			p.GameBuild = value
			return nil
		}
		return errors.New("duplicate or out-of-range owner configuration value")
	}
	if ownerOnly {
		return errors.New("configuration directive is not owned by owner.cfg")
	}
	switch command {
	case "exec":
		if len(fields) == 2 {
			return p.read(root, fields[1], false)
		}
	case "endpoint_add_tcp", "endpoint_add_udp":
		if len(fields) != 2 {
			return errors.New("game allocation has an invalid endpoint")
		}
		if command == "endpoint_add_tcp" && p.Allocation.TCP == "" {
			p.Allocation.TCP = fields[1]
			return nil
		}
		if command == "endpoint_add_udp" && p.Allocation.UDP == "" {
			p.Allocation.UDP = fields[1]
			return nil
		}
		return errors.New("duplicate game allocation in configuration")
	case "ensure":
		if len(fields) == 2 {
			for _, name := range []string{"mapmanager", "spawnmanager", "basic-gamemode", "fivem-map-skater", "chat", "hardcap"} {
				if fields[1] == name {
					p.Resources = append(p.Resources, name)
					return nil
				}
			}
			return errors.New("resource is outside the pinned vanilla recipe")
		}
	case "set":
		if len(fields) == 3 && (strings.EqualFold(fields[1], "onesync") && fields[2] == "on" ||
			strings.EqualFold(fields[1], "resources_useSystemChat") && fields[2] == "true" ||
			strings.EqualFold(fields[1], "steam_webApiKey") && fields[2] == "none") {
			return nil
		}
	}
	return errors.New("unsupported configuration directive")
}

func configFields(line string) ([]string, error) {
	var fields []string
	for line = strings.TrimSpace(line); line != "" && line[0] != '#'; line = strings.TrimSpace(line) {
		var value string
		if line[0] == '"' {
			end := strings.IndexByte(line[1:], '"')
			if end < 0 {
				return nil, errors.New("unclosed quoted configuration value")
			}
			value, line = line[1:1+end], line[2+end:]
			if line != "" && !strings.ContainsRune(" \t#", rune(line[0])) {
				return nil, errors.New("missing separator after quoted value")
			}
		} else {
			end := strings.IndexAny(line, " \t#")
			if end < 0 {
				end = len(line)
			}
			value, line = line[:end], line[end:]
		}
		if strings.ContainsAny(value, "\x00\r\n;\\\"") {
			return nil, errors.New("unsupported character in configuration value")
		}
		fields = append(fields, value)
	}
	return fields, nil
}
