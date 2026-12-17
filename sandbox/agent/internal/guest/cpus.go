package guest

import "runtime"

func numCPU() int { return runtime.NumCPU() }
