package recoveryset

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
)

func TestReadJetStreamInfoRetriesLostResponse(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	attempts := 0
	got, err := readJetStreamInfo(ctx, func(requestCtx context.Context) (string, error) {
		attempts++
		deadline, ok := requestCtx.Deadline()
		if !ok || time.Until(deadline) > 5*time.Second {
			t.Fatal("JetStream metadata request inherited the backup deadline")
		}
		if attempts == 1 {
			return "", context.DeadlineExceeded
		}
		return "recovered", nil
	})
	if err != nil || got != "recovered" || attempts != 2 {
		t.Fatalf("lost response was not recovered: result=%q, attempts=%d, error=%v", got, attempts, err)
	}
}

func TestReadJetStreamInfoStopsOnPermanentError(t *testing.T) {
	attempts := 0
	_, err := readJetStreamInfo(context.Background(), func(context.Context) (string, error) {
		attempts++
		return "", nats.ErrStreamNotFound
	})
	if !errors.Is(err, nats.ErrStreamNotFound) || attempts != 1 {
		t.Fatalf("unexpected retry of permanent result: attempts=%d, error=%v", attempts, err)
	}
}

func TestReadJetStreamInfoLimitsRetryAttempts(t *testing.T) {
	attempts := 0
	_, err := readJetStreamInfo(context.Background(), func(context.Context) (string, error) {
		attempts++
		return "", nats.ErrNoResponders
	})
	if !errors.Is(err, nats.ErrNoResponders) || attempts != 3 {
		t.Fatalf("unexpected retry limit: attempts=%d, error=%v", attempts, err)
	}
}

func TestReadJetStreamInfoHonorsOverallDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	attempts := 0
	_, err := readJetStreamInfo(ctx, func(requestCtx context.Context) (string, error) {
		attempts++
		<-requestCtx.Done()
		return "", requestCtx.Err()
	})
	if !errors.Is(err, context.DeadlineExceeded) || attempts != 1 {
		t.Fatalf("read exceeded parent deadline: attempts=%d, error=%v", attempts, err)
	}
}
