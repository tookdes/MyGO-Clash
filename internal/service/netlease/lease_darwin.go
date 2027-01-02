package netlease

// The Darwin core pins routes to its own utun and uses a temporary
// SCDynamicStore resolver. Both lifetimes are already owned by the OS.
const ServiceRevision = 14

func Bind(string)        {}
func Sweep(string) error { return nil }
