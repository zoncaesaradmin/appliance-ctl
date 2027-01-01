package recoveryset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/zoncaesaradmin/appliance-ctl/internal/clustertopology"
)

const MessagingManifestPath = "messaging-streams.json"

type messagingManifest struct {
	Streams []streamBackup `json:"streams"`
}
type streamBackup struct {
	Config    nats.StreamConfig   `json:"config"`
	State     nats.StreamState    `json:"state"`
	Consumers []nats.ConsumerInfo `json:"consumers"`
	Path      string              `json:"path"`
	SHA256    string              `json:"sha256"`
	Size      int64               `json:"size"`
}

type jetStreamResponse struct {
	Error          *nats.APIError     `json:"error,omitempty"`
	Config         *nats.StreamConfig `json:"config,omitempty"`
	State          *nats.StreamState  `json:"state,omitempty"`
	DeliverSubject string             `json:"deliver_subject,omitempty"`
}

const jetStreamRequestTimeout = 30 * time.Second

// A read-only request issued during an election or reconnect can lose its
// response even after the broker has recovered. Do not give individual reads
// the entire recovery-set deadline while application writers are stopped.
func readJetStreamInfo[T any](ctx context.Context, read func(context.Context) (T, error)) (T, error) {
	for attempt := 0; ; attempt++ {
		requestCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		result, err := read(requestCtx)
		cancel()
		retryable := errors.Is(err, context.DeadlineExceeded) || errors.Is(err, nats.ErrTimeout) ||
			errors.Is(err, nats.ErrNoResponders) || errors.Is(err, nats.ErrDisconnected)
		if !retryable || ctx.Err() != nil || attempt == 2 {
			return result, err
		}
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func inspectStream(ctx context.Context, js nats.JetStreamContext, name string) (*nats.StreamInfo, error) {
	return readJetStreamInfo(ctx, func(requestCtx context.Context) (*nats.StreamInfo, error) {
		return js.StreamInfo(name, nats.Context(requestCtx))
	})
}

func inspectConsumer(ctx context.Context, js nats.JetStreamContext, stream, name string) (*nats.ConsumerInfo, error) {
	return readJetStreamInfo(ctx, func(requestCtx context.Context) (*nats.ConsumerInfo, error) {
		return js.ConsumerInfo(stream, name, nats.Context(requestCtx))
	})
}

func requestJetStream(ctx context.Context, nc *nats.Conn, subject string, value any, response any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	requestCtx, cancel := context.WithTimeout(ctx, jetStreamRequestTimeout)
	defer cancel()
	msg, err := nc.RequestWithContext(requestCtx, subject, data)
	if err != nil {
		return err
	}
	var result jetStreamResponse
	if err := json.Unmarshal(msg.Data, &result); err != nil {
		return err
	}
	if result.Error != nil {
		return result.Error
	}
	if response != nil {
		return json.Unmarshal(msg.Data, response)
	}
	return nil
}

// The pinned broker reports code 10005 when its placement group has not yet
// learned enough eligible peers. Retry explicit placement rejections only;
// an ambiguous timeout after accepting a restore requires a journaled retry.
func requestStreamRestore(ctx context.Context, nc *nats.Conn, name string, config nats.StreamConfig, state nats.StreamState, response *jetStreamResponse) error {
	waitCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	for {
		err := requestJetStream(waitCtx, nc, "$JS.API.STREAM.RESTORE."+name, map[string]any{"config": config, "state": state}, response)
		var apiErr *nats.APIError
		if err == nil || !errors.As(err, &apiErr) || apiErr.ErrorCode != 10005 {
			return err
		}
		if apiErr.Description != "no suitable peers for placement" && apiErr.Description != "no suitable peers for placement, peer offline" {
			return err
		}
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("wait for JetStream restore placement: %w", err)
		case <-time.After(time.Second):
		}
	}
}

func streamNames(ctx context.Context, nc *nats.Conn, subject, field string) ([]string, error) {
	type namePage struct {
		Total     int      `json:"total"`
		Streams   []string `json:"streams"`
		Consumers []string `json:"consumers"`
	}
	var names []string
	for {
		page, err := readJetStreamInfo(ctx, func(requestCtx context.Context) (namePage, error) {
			var page namePage
			err := requestJetStream(requestCtx, nc, subject, map[string]int{"offset": len(names)}, &page)
			return page, err
		})
		if err != nil {
			return nil, err
		}
		values := page.Streams
		if field == "consumers" {
			values = page.Consumers
		}
		names = append(names, values...)
		if len(names) >= page.Total {
			return names, nil
		}
		if len(values) == 0 {
			return nil, fmt.Errorf("JetStream incomplete name list")
		}
	}
}

// ExportMessaging uses the native JetStream snapshot including durable
// consumers and their acknowledgement positions. Writers must be stopped.
func ExportMessaging(ctx context.Context, nc *nats.Conn, root string) ([]Artifact, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	names, err := streamNames(ctx, nc, "$JS.API.STREAM.NAMES", "streams")
	if err != nil {
		return nil, err
	}
	js, err := nc.JetStream()
	if err != nil {
		return nil, err
	}
	manifest := messagingManifest{}
	var artifacts []Artifact
	if err := os.MkdirAll(filepath.Join(root, "messaging-streams"), 0700); err != nil {
		return nil, err
	}
	for index, name := range names {
		info, err := inspectStream(ctx, js, name)
		if err != nil {
			return nil, fmt.Errorf("inspect JetStream stream %s for backup: %w", name, err)
		}
		if info.Config.Storage != nats.FileStorage {
			return nil, fmt.Errorf("JetStream stream %s uses memory storage and cannot be snapshotted", name)
		}
		consumers, err := streamNames(ctx, nc, "$JS.API.CONSUMER.NAMES."+name, "consumers")
		if err != nil {
			return nil, err
		}
		backup := streamBackup{Path: fmt.Sprintf("messaging-streams/%06d.snapshot", index)}
		for _, consumer := range consumers {
			ci, err := inspectConsumer(ctx, js, name, consumer)
			if err != nil {
				return nil, fmt.Errorf("inspect JetStream consumer %s/%s for backup: %w", name, consumer, err)
			}
			backup.Consumers = append(backup.Consumers, *ci)
		}
		if err := snapshotStream(ctx, nc, name, filepath.Join(root, backup.Path), &backup); err != nil {
			return nil, err
		}
		manifest.Streams = append(manifest.Streams, backup)
		artifacts = append(artifacts, Artifact{Path: backup.Path, SHA256: backup.SHA256})
	}
	artifact, err := saveLogicalManifest(root, MessagingManifestPath, manifest)
	if err != nil {
		return nil, err
	}
	return append(artifacts, artifact), nil
}

func snapshotStream(ctx context.Context, nc *nats.Conn, name, path string, backup *streamBackup) error {
	inbox := nats.NewInbox()
	sub, err := nc.SubscribeSync(inbox)
	if err != nil {
		return err
	}
	defer sub.Unsubscribe()
	if err := nc.FlushWithContext(ctx); err != nil {
		return err
	}
	var response jetStreamResponse
	if err := requestJetStream(ctx, nc, "$JS.API.STREAM.SNAPSHOT."+name, map[string]any{"deliver_subject": inbox, "jsck": true, "chunk_size": 128 << 10}, &response); err != nil {
		return err
	}
	if response.Config == nil || response.State == nil {
		return fmt.Errorf("JetStream incomplete snapshot response")
	}
	backup.Config = *response.Config
	backup.State = *response.State
	reader := &snapshotReader{ctx: ctx, sub: sub}
	backup.SHA256, backup.Size, err = writeLogicalArtifact(path, reader)
	return err
}

type snapshotReader struct {
	ctx       context.Context
	sub       *nats.Subscription
	remaining []byte
}

func (r *snapshotReader) Read(p []byte) (int, error) {
	if len(r.remaining) == 0 {
		ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
		defer cancel()
		msg, err := r.sub.NextMsgWithContext(ctx)
		if err != nil {
			return 0, err
		}
		if len(msg.Data) == 0 {
			return 0, io.EOF
		}
		// Acknowledge each chunk to release server flow control.
		if err := msg.Respond(nil); err != nil {
			return 0, err
		}
		r.remaining = msg.Data
	}
	n := copy(p, r.remaining)
	r.remaining = r.remaining[n:]
	return n, nil
}

// RestoreMessaging restores snapshots into an empty or identically restored
// broker. Native snapshots preserve messages, sequence numbers and consumers.
func RestoreMessaging(ctx context.Context, nc *nats.Conn, root string, replicas int) error {
	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	var manifest messagingManifest
	if err := loadLogicalManifest(root, MessagingManifestPath, &manifest); err != nil {
		return err
	}
	if !clustertopology.QualifiedServerCount(replicas) {
		return fmt.Errorf("invalid JetStream replica factor")
	}
	js, err := nc.JetStream()
	if err != nil {
		return err
	}
	allowed := map[string]bool{}
	for i, backup := range manifest.Streams {
		name := backup.Config.Name
		if name == "" || strings.ContainsAny(name, ".*> \t\r\n") || allowed[name] || backup.Path != fmt.Sprintf("messaging-streams/%06d.snapshot", i) {
			return fmt.Errorf("invalid stream manifest")
		}
		allowed[name] = true
		if err := verifyLogicalArtifact(root, backup.Path, backup.SHA256, backup.Size); err != nil {
			return err
		}
		if _, err := inspectStream(ctx, js, name); err == nil {
			if err := verifyRestoredStream(ctx, js, backup, replicas); err != nil {
				return err
			}
			config := backup.Config
			config.Replicas = replicas
			requestCtx, cancel := context.WithTimeout(ctx, jetStreamRequestTimeout)
			_, err := js.UpdateStream(&config, nats.Context(requestCtx))
			cancel()
			if err != nil {
				return err
			}
			continue
		} else if !errors.Is(err, nats.ErrStreamNotFound) {
			return err
		}
		original := backup.Config
		// Pause time-based retention until snapshot contents have been verified.
		restoreConfig := original
		restoreConfig.Replicas = replicas
		restoreConfig.MaxAge = 0
		var response jetStreamResponse
		if err := requestStreamRestore(ctx, nc, name, restoreConfig, backup.State, &response); err != nil {
			return err
		}
		if response.DeliverSubject == "" {
			return fmt.Errorf("missing stream restore delivery subject")
		}
		if err := streamRestoreChunks(ctx, nc, response.DeliverSubject, filepath.Join(root, backup.Path)); err != nil {
			return err
		}
		if err := verifyRestoredStream(ctx, js, backup, replicas); err != nil {
			return err
		}
		original.Replicas = replicas
		requestCtx, cancel := context.WithTimeout(ctx, jetStreamRequestTimeout)
		_, err = js.UpdateStream(&original, nats.Context(requestCtx))
		cancel()
		if err != nil {
			return err
		}
	}
	names, err := streamNames(ctx, nc, "$JS.API.STREAM.NAMES", "streams")
	if err != nil {
		return err
	}
	for _, name := range names {
		if !allowed[name] {
			return fmt.Errorf("destination has unexpected JetStream stream %s", name)
		}
	}
	return nil
}

func streamRestoreChunks(ctx context.Context, nc *nats.Conn, subject, path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	chunk := make([]byte, 128<<10)
	for {
		n, err := file.Read(chunk)
		if n > 0 {
			requestCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			response, reqErr := nc.RequestWithContext(requestCtx, subject, chunk[:n])
			cancel()
			if reqErr != nil {
				return reqErr
			}
			if len(response.Data) > 0 {
				var result jetStreamResponse
				if err := json.Unmarshal(response.Data, &result); err != nil {
					return err
				}
				if result.Error != nil {
					return result.Error
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	requestCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	response, err := nc.RequestWithContext(requestCtx, subject, nil)
	if err != nil {
		return err
	}
	var result jetStreamResponse
	if err := json.Unmarshal(response.Data, &result); err != nil {
		return err
	}
	if result.Error != nil {
		return result.Error
	}
	return nil
}

func verifyRestoredStream(ctx context.Context, js nats.JetStreamContext, backup streamBackup, replicas int) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	var err error
	for ctx.Err() == nil {
		err = checkRestoredStream(ctx, js, backup, replicas)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for restored JetStream stream %s: %w", backup.Config.Name, err)
		case <-time.After(250 * time.Millisecond):
		}
	}
	return errors.Join(ctx.Err(), err)
}

func checkRestoredStream(ctx context.Context, js nats.JetStreamContext, backup streamBackup, replicas int) error {
	info, err := inspectStream(ctx, js, backup.Config.Name)
	if err != nil {
		return err
	}
	if info.Config.Replicas != replicas || info.State.Msgs != backup.State.Msgs || info.State.Bytes != backup.State.Bytes || info.State.FirstSeq != backup.State.FirstSeq || info.State.LastSeq != backup.State.LastSeq || info.State.Consumers != len(backup.Consumers) {
		return fmt.Errorf("JetStream restore verification failed for %s", backup.Config.Name)
	}
	if replicas > 1 {
		if info.Cluster == nil || info.Cluster.Leader == "" || len(info.Cluster.Replicas) != replicas-1 {
			return fmt.Errorf("JetStream stream %s has not formed a %d-member group", backup.Config.Name, replicas)
		}
		for _, peer := range info.Cluster.Replicas {
			if !peer.Current || peer.Offline {
				return fmt.Errorf("JetStream stream %s is still replicating", backup.Config.Name)
			}
		}
	}
	for _, consumer := range backup.Consumers {
		ci, err := inspectConsumer(ctx, js, backup.Config.Name, consumer.Name)
		if err != nil {
			return err
		}
		if replicas > 1 && ci.Config.Replicas > 0 && ci.Config.Replicas < replicas {
			updated := ci.Config
			updated.Replicas = replicas
			requestCtx, cancel := context.WithTimeout(ctx, jetStreamRequestTimeout)
			_, err := js.UpdateConsumer(backup.Config.Name, &updated, nats.Context(requestCtx))
			cancel()
			if err != nil {
				return err
			}
			return fmt.Errorf("waiting for consumer %s replica assignment", consumer.Name)
		}
		if replicas > 1 && (ci.Cluster == nil || ci.Cluster.Leader == "" || len(ci.Cluster.Replicas) != replicas-1) {
			return fmt.Errorf("consumer %s has not formed a replicated group", consumer.Name)
		}
		if (ci.AckFloor.Stream != consumer.AckFloor.Stream || ci.AckFloor.Consumer != consumer.AckFloor.Consumer) || ci.Delivered.Stream != consumer.Delivered.Stream || ci.Delivered.Consumer != consumer.Delivered.Consumer {
			return fmt.Errorf("JetStream consumer acknowledgement state differs for %s/%s", backup.Config.Name, consumer.Name)
		}
	}
	return nil
}

func resetMessaging(ctx context.Context, nc *nats.Conn) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	names, err := streamNames(ctx, nc, "$JS.API.STREAM.NAMES", "streams")
	if err != nil {
		return err
	}
	js, err := nc.JetStream()
	if err != nil {
		return err
	}
	for _, name := range names {
		requestCtx, cancel := context.WithTimeout(ctx, jetStreamRequestTimeout)
		err := js.DeleteStream(name, nats.Context(requestCtx))
		cancel()
		if err != nil {
			return err
		}
	}
	return nil
}
