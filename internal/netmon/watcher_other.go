//go:build !darwin && !linux

package netmon

// Other platforms (e.g. Windows) rely on the wall-clock & interface snapshot
// polling ticker inside Monitor.Run.
func newOSWatcher() (osWatcher, error) { return nil, nil }
