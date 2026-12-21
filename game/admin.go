// Package game contains the application-owned, offline game resource assets.
package game

import "embed"

//go:embed nodeveyr_admin/fxmanifest.lua nodeveyr_admin/server.lua nodeveyr_admin/client.lua nodeveyr_admin/gameplay.lua nodeveyr_admin/gameplay-client.lua nodeveyr_admin/ui/*
var Admin embed.FS
