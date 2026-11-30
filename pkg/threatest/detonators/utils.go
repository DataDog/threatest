package detonators

import (
	"fmt"
	"gopkg.in/alessio/shellescape.v1"
)

// DetonationUUIDEnvVar is the environment variable through which local and SSH command
// detonators expose the detonation UUID to the command being run
const DetonationUUIDEnvVar = "THREATEST_DETONATION_UUID"

func FormatCommand(rawCommand string, detonationUuid string) string {
	return fmt.Sprintf(
		`cp /bin/bash /tmp/%[1]s; (%[3]s=%[1]s /tmp/%[1]s -c %[2]s || true) && rm /tmp/%[1]s`,
		detonationUuid, shellescape.Quote(rawCommand), DetonationUUIDEnvVar,
	)
}
