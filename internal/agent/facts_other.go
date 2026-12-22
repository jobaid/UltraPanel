//go:build !linux

package agent

import agentv1 "github.com/ourpanel/ourpanel/gen/ourpanel/agent/v1"

// hostFacts is a no-op on non-Linux development machines.
func hostFacts(*agentv1.NodeInfo, string) {}
