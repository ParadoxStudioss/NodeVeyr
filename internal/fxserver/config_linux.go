package fxserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
)

type Allocation struct {
	TCP string `json:"tcp"`
	UDP string `json:"udp"`
}

func (a Allocation) address() (netip.AddrPort, error) {
	if a.TCP == "" {
		return netip.AddrPort{}, errors.New("game TCP allocation is required")
	}
	if a.UDP == "" {
		return netip.AddrPort{}, errors.New("game UDP allocation is required")
	}
	tcp, tcpErr := netip.ParseAddrPort(a.TCP)
	udp, udpErr := netip.ParseAddrPort(a.UDP)
	if tcpErr != nil || udpErr != nil || !tcp.Addr().Is4() || !udp.Addr().Is4() || tcp.Port() == 0 || udp.Port() == 0 {
		return netip.AddrPort{}, errors.New("game allocations must be literal IPv4 addresses with a nonzero port")
	}
	if tcp != udp {
		return netip.AddrPort{}, errors.New("game TCP and UDP allocations must use the same address and port")
	}
	return tcp, nil
}

func (a Allocation) probe() error {
	addr, err := a.address()
	if err != nil {
		return err
	}
	tcp, err := net.Listen("tcp4", addr.String())
	if err != nil {
		return errors.New("game TCP allocation is already bound or unavailable on this host")
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", addr.String())
	if err != nil {
		return errors.New("game UDP allocation is already bound or unavailable on this host")
	}
	return udp.Close()
}

type GameConfig struct {
	Directory          string            `json:"-"`
	Allocation         Allocation        `json:"allocation"`
	MaxClients         int               `json:"maxClients"`
	GameBuild          int               `json:"gameBuild"`
	FrameworkSettings  map[string]string `json:"frameworkSettings,omitempty"`
	FrameworkResources []string          `json:"frameworkResources,omitempty"`
	StudioResource     string            `json:"-"`
}

func Configure(ctx context.Context, data string, allocation Allocation) (GameConfig, error) {
	if err := allocation.probe(); err != nil {
		return GameConfig{}, err
	}
	runtime, err := Active(data)
	if err != nil {
		return GameConfig{}, fmt.Errorf("configure game after runtime installation: %w", err)
	}
	directory, err := materializeRecipe(ctx, data, runtime)
	if err != nil {
		return GameConfig{}, err
	}
	owner := filepath.Join(directory, "owner.cfg")
	if _, err := os.Lstat(owner); errors.Is(err, fs.ErrNotExist) {
		if err := atomicFile(owner, []byte("sv_maxclients 8\nsv_enforceGameBuild 3751\n")); err != nil {
			return GameConfig{}, err
		}
	} else if err != nil {
		return GameConfig{}, err
	}
	config, err := loadOwnerConfig(directory, allocation)
	if err != nil {
		return GameConfig{}, err
	}
	filename := filepath.Join(directory, ".nodeveyr-allocation.json")
	previous, err := readPrivate(filename)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return GameConfig{}, err
	}
	dataBytes, err := json.Marshal(allocation)
	if err != nil {
		return GameConfig{}, err
	}
	if string(previous) == string(dataBytes) {
		return config, nil
	}
	if len(previous) > 0 {
		if err := atomicFile(filename+".previous", previous); err != nil {
			return GameConfig{}, err
		}
	}
	return config, atomicFile(filename, dataBytes)
}

func ReadConfig(data string, runtime Runtime) (GameConfig, error) {
	directory := filepath.Join(data, "server-data")
	if err := validateRecipe(directory, runtime); err != nil {
		return GameConfig{}, err
	}
	input, err := readPrivate(filepath.Join(directory, ".nodeveyr-allocation.json"))
	if err != nil {
		return GameConfig{}, err
	}
	var allocation Allocation
	if err := json.Unmarshal(input, &allocation); err != nil {
		return GameConfig{}, errors.New("invalid saved game allocation")
	}
	if _, err := allocation.address(); err != nil {
		return GameConfig{}, err
	}
	return loadOwnerConfig(directory, allocation)
}

func loadOwnerConfig(directory string, allocation Allocation) (GameConfig, error) {
	config := GameConfig{Directory: directory, Allocation: allocation, MaxClients: 8, GameBuild: 3751}
	filename := filepath.Join(directory, "owner.cfg")
	if _, err := readPrivate(filename); err != nil {
		return GameConfig{}, err
	}
	parsed, err := previewConfig(directory, "owner.cfg", true)
	if err != nil {
		return GameConfig{}, err
	}
	if parsed.MaxClients != 0 {
		config.MaxClients = parsed.MaxClients
	}
	if parsed.GameBuild != 0 {
		config.GameBuild = parsed.GameBuild
	}
	config.FrameworkSettings = parsed.FrameworkSettings
	config.FrameworkResources = parsed.Resources
	return config, nil
}

func ownedDirectory(directory string) error {
	info, err := os.Lstat(directory)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("game data directory must be private and owned by the workload UID")
	}
	return nil
}

func readPrivate(filename string) ([]byte, error) {
	return readPrivateBounded(filename, 64<<10)
}

func readPrivateBounded(filename string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(filename)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes || info.Mode().Perm()&0o077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("game configuration file must be private and owned by the workload UID")
	}
	return os.ReadFile(filename)
}

func atomicFile(filename string, body []byte) error {
	directory := filepath.Dir(filename)
	file, err := os.CreateTemp(directory, ".saved-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(body)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), filename); err != nil {
		return err
	}
	return syncDirectory(directory)
}
