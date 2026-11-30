package detonators

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFormatCommandExposesDetonationUUID(t *testing.T) {
	command := FormatCommand(`echo "hello"`, "my-uuid")
	assert.Equal(t, `cp /bin/bash /tmp/my-uuid; (THREATEST_DETONATION_UUID=my-uuid /tmp/my-uuid -c 'echo "hello"' || true) && rm /tmp/my-uuid`, command)
}

func TestLocalCommandExecutorExposesDetonationUUID(t *testing.T) {
	if runtime.GOOS == "darwin" {
		// macOS kills copies of /bin/bash because of code signing, so the detonation doesn't run
		t.Skip("local command detonation does not run on macOS")
	}
	outputFile := filepath.Join(t.TempDir(), "uuid")

	executor := &LocalCommandExecutor{}
	id, err := executor.RunCommand(`echo -n "$THREATEST_DETONATION_UUID" > ` + outputFile)
	require.NoError(t, err)

	output, err := os.ReadFile(outputFile)
	require.NoError(t, err)
	assert.Equal(t, id, strings.TrimSpace(string(output)))
	assert.NotEmpty(t, id)
}
