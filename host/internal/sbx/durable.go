package sbx

import "github.com/blink-new/blinkvm/host/internal/durable"

// A local sandbox's record and checkpoint are its only copy: writes a crash must not undo or tear (package durable).
var (
	writeSynced   = durable.WriteSynced
	syncDir       = durable.SyncDir
	replaceSynced = durable.ReplaceSynced
	syncTree      = durable.SyncTree
)
