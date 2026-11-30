// Linux stub for the macOS memory-pressure monitor.
package pressure

type Monitor struct{}

// Open reports that the native pressure monitor is unavailable on Linux.
func Open() (*Monitor, error) { return nil, Unavailable }

// Read reports that native memory-pressure samples are unavailable on Linux.
func (m *Monitor) Read() (Sample, error) { return Sample{}, Unavailable }

// Events returns a nil channel because Linux emits no monitor events.
func (m *Monitor) Events() <-chan struct{} { return nil }

// Close has no native subscription to release on Linux.
func (m *Monitor) Close() {}
