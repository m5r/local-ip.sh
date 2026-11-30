//go:build !linux

package cmd

import (
	"context"

	"github.com/rs/zerolog"
)

// keepHallpassStopped only warns: hallpass exists on Fly.io's Linux machines alone.
func keepHallpassStopped(ctx context.Context, logger zerolog.Logger) {
	logger.Warn().Msg("--stop-hallpass has no effect outside Linux")
}
