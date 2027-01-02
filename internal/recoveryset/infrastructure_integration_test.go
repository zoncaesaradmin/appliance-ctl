package recoveryset

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/minio-go/v7/pkg/tags"
	"github.com/nats-io/nats.go"
)

func localPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	return port
}
func waitLocal(t *testing.T, fn func() error) {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	var err error
	for time.Now().Before(deadline) {
		if err = fn(); err == nil {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatal(err)
}
func startLocal(t *testing.T, binary string, env []string, args ...string) *exec.Cmd {
	t.Helper()
	out, err := os.CreateTemp(t.TempDir(), "process-*.log")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		out.Close()
		t.Fatal(err)
	}
	out.Close()
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd
}
func waitNativeBrokerHealth(t *testing.T, monitors []int) {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second}
	run := func(ctx context.Context, _ string, args ...string) (string, error) {
		var index int
		if _, err := fmt.Sscanf(args[5], "message-broker-%d", &index); err != nil || index < 0 || index >= len(monitors) {
			return "", fmt.Errorf("invalid broker monitor request")
		}
		path := strings.TrimPrefix(args[len(args)-1], "http://127.0.0.1:8222")
		request, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("http://127.0.0.1:%d%s", monitors[index], path), nil)
		if err != nil {
			return "", err
		}
		response, err := client.Do(request)
		if err != nil {
			return "", err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			return "", err
		}
		if response.StatusCode != http.StatusOK {
			return "", fmt.Errorf("HTTP %d: %s", response.StatusCode, body)
		}
		return string(body), nil
	}
	waitLocal(t, func() error {
		return BrokerReplicationCurrent(context.Background(), run, "fixture", len(monitors))
	})
}

type nativeBrokerCluster struct {
	members  [3]*exec.Cmd
	configs  [3]string
	monitors [3]int
	conn     *nats.Conn
}

func startNativeBrokerCluster(t *testing.T, binary, root string) *nativeBrokerCluster {
	t.Helper()
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	var clients, routes, monitors [3]int
	cluster := &nativeBrokerCluster{}
	for i := range clients {
		clients[i], routes[i], monitors[i] = localPort(t), localPort(t), localPort(t)
	}
	var routeURLs []string
	for _, p := range routes {
		routeURLs = append(routeURLs, fmt.Sprintf("nats://127.0.0.1:%d", p))
	}
	for i := range clients {
		config := fmt.Sprintf("server_name: message-broker-%d\nport: %d\nhttp: 127.0.0.1:%d\njetstream {store_dir: %q}\ncluster {name: test, listen: 127.0.0.1:%d, routes: [%s]}\n", i, clients[i], monitors[i], filepath.Join(root, fmt.Sprintf("node%d", i)), routes[i], strings.Join(routeURLs, ","))
		path := filepath.Join(root, fmt.Sprintf("node%d.conf", i))
		if err := os.WriteFile(path, []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		cluster.configs[i] = path
		cluster.members[i] = startLocal(t, binary, nil, "-c", path)
	}
	var target *nats.Conn
	waitLocal(t, func() error {
		var err error
		var endpoints []string
		for _, port := range clients {
			endpoints = append(endpoints, fmt.Sprintf("nats://127.0.0.1:%d", port))
		}
		target, err = nats.Connect(strings.Join(endpoints, ","), nats.MaxReconnects(-1), nats.ReconnectWait(100*time.Millisecond))
		return err
	})
	t.Cleanup(target.Close)
	targetJS, err := target.JetStream()
	if err != nil {
		t.Fatal(err)
	}
	waitLocal(t, func() error { _, err := targetJS.AccountInfo(); return err })
	waitNativeBrokerHealth(t, monitors[:])
	cluster.monitors = monitors
	cluster.conn = target
	return cluster
}

func TestNativeJetStreamMigration(t *testing.T) {
	binary := os.Getenv("ZON_TEST_NATS_SERVER")
	if binary == "" {
		t.Skip("set ZON_TEST_NATS_SERVER to the pinned binary")
	}
	ctx := context.Background()
	root := t.TempDir()
	sourceBinary := os.Getenv("ZON_TEST_NATS_SOURCE_SERVER")
	if sourceBinary == "" {
		sourceBinary = binary
	}
	oldPort := localPort(t)
	startLocal(t, sourceBinary, nil, "-a", "127.0.0.1", "-p", fmt.Sprint(oldPort), "-js", "-sd", filepath.Join(root, "old"))
	var old *nats.Conn
	waitLocal(t, func() error {
		var err error
		old, err = nats.Connect(fmt.Sprintf("nats://127.0.0.1:%d", oldPort))
		return err
	})
	defer old.Close()
	js, err := old.JetStream()
	if err != nil {
		t.Fatal(err)
	}
	_, err = js.AddStream(&nats.StreamConfig{Name: "identity", Subjects: []string{"event.identity.>"}, Storage: nats.FileStorage, MaxAge: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"consumed", "pending"} {
		if _, err := js.Publish("event.identity.test", []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	_, err = js.AddConsumer("identity", &nats.ConsumerConfig{Durable: "durable", AckPolicy: nats.AckExplicitPolicy, FilterSubject: "event.identity.test"})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := js.PullSubscribe("event.identity.test", "durable", nats.Bind("identity", "durable"))
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := sub.Fetch(1, nats.MaxWait(3*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := msgs[0].AckSync(); err != nil {
		t.Fatal(err)
	}
	sub.Unsubscribe()
	backup := filepath.Join(root, "backup")
	if err := os.Mkdir(backup, 0700); err != nil {
		t.Fatal(err)
	}
	artifacts, err := ExportMessaging(ctx, old, backup)
	if err != nil {
		t.Fatal(err)
	}
	if len(artifacts) != 2 {
		t.Fatalf("unexpected artifacts: %v", artifacts)
	}
	// Same-node recovery uses the same snapshot with the singleton replica
	// policy and must preserve the durable acknowledgement position.
	if err := resetMessaging(ctx, old); err != nil {
		t.Fatal(err)
	}
	if err := RestoreMessaging(ctx, old, backup, 1); err != nil {
		t.Fatalf("singleton restore: %v", err)
	}
	singleton, err := js.StreamInfo("identity")
	if err != nil || singleton.Config.Replicas != 1 || singleton.State.Msgs != 2 {
		t.Fatalf("singleton stream state: %+v, %v", singleton, err)
	}
	singletonConsumer, err := js.ConsumerInfo("identity", "durable")
	if err != nil || singletonConsumer.AckFloor.Stream != 1 {
		t.Fatalf("singleton durable state: %+v, %v", singletonConsumer, err)
	}
	cluster := startNativeBrokerCluster(t, binary, root)
	target := cluster.conn
	targetJS, err := target.JetStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := RestoreMessaging(ctx, target, backup, 3); err != nil {
		t.Fatal(err)
	}
	// Native restore can report current Raft peers while the broker health
	// endpoint rejects the restored stream. Check each member before any restart.
	waitNativeBrokerHealth(t, cluster.monitors[:])
	if err := RestoreMessaging(ctx, target, backup, 3); err != nil {
		t.Fatalf("retry: %v", err)
	}
	info, err := targetJS.StreamInfo("identity")
	if err != nil || info.Config.Replicas != 3 {
		t.Fatalf("replicas: %v", err)
	}
	restored, err := targetJS.PullSubscribe("event.identity.test", "durable", nats.Bind("identity", "durable"))
	if err != nil {
		t.Fatal(err)
	}
	var got []*nats.Msg
	waitLocal(t, func() error {
		var err error
		got, err = restored.Fetch(1, nats.MaxWait(time.Second))
		return err
	})
	if len(got) != 1 || string(got[0].Data) != "pending" {
		t.Fatal("pending delivery lost")
	}
	restored.Unsubscribe()
	// Prove both the recovered identity data and new acknowledged writes
	// survive sequential member losses, including the active stream leader.
	check, err := targetJS.AddStream(&nats.StreamConfig{Name: "recovery_failover", Subjects: []string{"recovery.member.>"}, Storage: nats.FileStorage, Replicas: 3})
	if err != nil {
		t.Fatal(err)
	}
	var leader int
	if check.Cluster == nil {
		t.Fatal("missing stream cluster")
	}
	if _, err := fmt.Sscanf(check.Cluster.Leader, "message-broker-%d", &leader); err != nil || leader < 0 || leader >= len(cluster.members) {
		t.Fatalf("invalid leader %s", check.Cluster.Leader)
	}
	expected := []string{}
	for i := 0; i < len(cluster.members); i++ {
		member := (leader + i) % len(cluster.members)
		t.Logf("NATS member %d stopped", member)
		if err := cluster.members[member].Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = cluster.members[member].Wait()
		value := fmt.Sprintf("acknowledged-while-member-%d-offline", member)
		waitLocal(t, func() error {
			info, err := targetJS.StreamInfo("recovery_failover")
			if err != nil {
				return err
			}
			if info.Cluster == nil || info.Cluster.Leader == "" || info.Cluster.Leader == fmt.Sprintf("message-broker-%d", member) {
				return fmt.Errorf("stream has not elected a surviving leader")
			}
			_, err = targetJS.Publish("recovery.member.write", []byte(value), nats.MsgId(value))
			return err
		})
		expected = append(expected, value)
		for index, value := range expected {
			message, err := targetJS.GetMsg("recovery_failover", uint64(index+1))
			if err != nil || string(message.Data) != value {
				t.Fatalf("acknowledged message %d lost: %v", index+1, err)
			}
		}
		cluster.members[member] = startLocal(t, binary, nil, "-c", cluster.configs[member])
		waitLocal(t, func() error {
			info, err := targetJS.StreamInfo("recovery_failover")
			if err != nil {
				return err
			}
			if info.Cluster == nil || len(info.Cluster.Replicas) != 2 {
				return fmt.Errorf("stream membership not restored")
			}
			for _, peer := range info.Cluster.Replicas {
				if !peer.Current || peer.Offline || peer.Lag != 0 {
					return fmt.Errorf("peer %s has not caught up", peer.Name)
				}
			}
			return nil
		})
		waitNativeBrokerHealth(t, cluster.monitors[:])
		t.Logf("NATS member %d rejoined; %d acknowledged messages present", member, len(expected))
	}
	// Export from the three-server provider and recover the same durable state
	// onto a fresh singleton store with its own replica policy.
	reverse := filepath.Join(root, "cluster-backup")
	if err := os.Mkdir(reverse, 0700); err != nil {
		t.Fatal(err)
	}
	// Wait for the complete stream inventory after the final leader election.
	waitLocal(t, func() error {
		names, err := streamNames(ctx, target, "$JS.API.STREAM.NAMES", "streams")
		if err != nil {
			return err
		}
		if len(names) != 2 {
			return fmt.Errorf("stream inventory is incomplete: %v", names)
		}
		return nil
	})
	if _, err := ExportMessaging(ctx, target, reverse); err != nil {
		t.Fatal(err)
	}
	if err := resetMessaging(ctx, old); err != nil {
		t.Fatal(err)
	}
	if err := RestoreMessaging(ctx, old, reverse, 1); err != nil {
		t.Fatal(err)
	}
	stream, err := js.StreamInfo("identity")
	if err != nil || stream.Config.Replicas != 1 || stream.State.Msgs != 2 {
		t.Fatalf("reverse stream: %+v %v", stream, err)
	}
	consumer, err := js.ConsumerInfo("identity", "durable")
	if err != nil || consumer.AckFloor.Stream != 1 {
		t.Fatalf("reverse durable: %+v %v", consumer, err)
	}
	for index, value := range expected {
		message, err := js.GetMsg("recovery_failover", uint64(index+1))
		if err != nil || string(message.Data) != value {
			t.Fatalf("reverse recovery lost acknowledged failover message %d: %v", index+1, err)
		}
	}
}

// Qualify the provider image transition on retained data, and the portable
// restore of an existing three-member provider (including an explicitly
// replicated durable consumer and the application's key/value stream).
func TestNativeJetStreamVersionRollout(t *testing.T) {
	binary := os.Getenv("ZON_TEST_NATS_SERVER")
	previous := os.Getenv("ZON_TEST_NATS_SOURCE_SERVER")
	if binary == "" || previous == "" {
		t.Skip("set ZON_TEST_NATS_SERVER and ZON_TEST_NATS_SOURCE_SERVER to the candidate and previous binaries")
	}
	ctx := context.Background()
	source := startNativeBrokerCluster(t, previous, filepath.Join(t.TempDir(), "source"))
	js, err := source.conn.JetStream()
	if err != nil {
		t.Fatal(err)
	}
	_, err = js.AddStream(&nats.StreamConfig{Name: "identity", Subjects: []string{"event.identity.>"}, Storage: nats.FileStorage, Replicas: 3})
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"consumed", "pending"} {
		if _, err := js.Publish("event.identity.test", []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	_, err = js.AddConsumer("identity", &nats.ConsumerConfig{Durable: "workers", FilterSubject: "event.identity.test", AckPolicy: nats.AckExplicitPolicy, Replicas: 3})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := js.PullSubscribe("event.identity.test", "workers", nats.Bind("identity", "workers"))
	if err != nil {
		t.Fatal(err)
	}
	messages, err := sub.Fetch(1, nats.MaxWait(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := messages[0].AckSync(); err != nil {
		t.Fatal(err)
	}
	if err := sub.Unsubscribe(); err != nil {
		t.Fatal(err)
	}
	kv, err := js.CreateKeyValue(&nats.KeyValueConfig{Bucket: "channel-delivery", Storage: nats.FileStorage, Replicas: 3})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kv.Put("delivery", []byte("recorded")); err != nil {
		t.Fatal(err)
	}
	waitNativeBrokerHealth(t, source.monitors[:])
	backup := t.TempDir()
	if _, err := ExportMessaging(ctx, source.conn, backup); err != nil {
		t.Fatal(err)
	}
	var manifest messagingManifest
	if err := loadLogicalManifest(backup, MessagingManifestPath, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Streams) != 2 {
		t.Fatalf("expected two recovered streams, found %d", len(manifest.Streams))
	}
	check := func(cluster *nativeBrokerCluster) {
		t.Helper()
		waitNativeBrokerHealth(t, cluster.monitors[:])
		client, err := cluster.conn.JetStream()
		if err != nil {
			t.Fatal(err)
		}
		for _, stream := range manifest.Streams {
			if err := verifyRestoredStream(ctx, client, stream, 3); err != nil {
				t.Fatal(err)
			}
		}
		for seq, value := range []string{"consumed", "pending"} {
			msg, err := client.GetMsg("identity", uint64(seq+1))
			if err != nil || string(msg.Data) != value {
				t.Fatalf("retained identity message %d lost: %v", seq+1, err)
			}
		}
		bucket, err := client.KeyValue("channel-delivery")
		if err != nil {
			t.Fatal(err)
		}
		entry, err := bucket.Get("delivery")
		if err != nil || string(entry.Value()) != "recorded" {
			t.Fatalf("retained key/value record lost: %v", err)
		}
	}
	destination := startNativeBrokerCluster(t, binary, filepath.Join(t.TempDir(), "destination"))
	if err := RestoreMessaging(ctx, destination.conn, backup, 3); err != nil {
		t.Fatal(err)
	}
	check(destination)
	if err := RestoreMessaging(ctx, destination.conn, backup, 3); err != nil {
		t.Fatal(err)
	}
	check(destination)
	// Restart each destination member without discarding its store. Multiple
	// recent server releases pass health immediately after restore but lose
	// the restored stream after metadata leadership moves.
	for i := range destination.members {
		if err := destination.members[i].Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = destination.members[i].Wait()
		destination.members[i] = startLocal(t, binary, nil, "-c", destination.configs[i])
		check(destination)
	}
	// Upgrade and roll back the previously installed provider one member at a
	// time, retaining the on-disk state and checking full health at each step.
	for _, version := range []string{binary, previous} {
		for i := range source.members {
			if err := source.members[i].Process.Signal(os.Interrupt); err != nil {
				t.Fatal(err)
			}
			_ = source.members[i].Wait()
			source.members[i] = startLocal(t, version, nil, "-c", source.configs[i])
			check(source)
			t.Logf("version rollout member %d healthy using %s", i, filepath.Base(filepath.Dir(version)))
		}
	}
}

// Explicit repairs are exclusively used on disposable fixture data. The
// installer itself performs the separately certified read-only audit.
func repairLocalBlobFixture(ctx context.Context, admin blobAdmin) error {
	var started struct {
		Token string `json:"clientToken"`
	}
	opts := []byte(`{"recursive":true,"dryRun":false,"remove":false,"scanMode":2}`)
	if err := admin.request(ctx, http.MethodPost, "/heal/", nil, opts, &started); err != nil {
		return err
	}
	if started.Token == "" {
		return fmt.Errorf("repair did not start")
	}
	for {
		var result struct {
			Summary string `json:"summary"`
			Detail  string `json:"detail"`
		}
		if err := admin.request(ctx, http.MethodPost, "/heal/", url.Values{"clientToken": {started.Token}}, nil, &result); err != nil {
			return err
		}
		if result.Detail != "" || (result.Summary != "finished" && result.Summary != "running" && result.Summary != "not started") {
			return fmt.Errorf("fixture repair did not finish")
		}
		if result.Summary == "finished" {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func TestLogicalBlobMigration(t *testing.T) {
	binary := os.Getenv("ZON_TEST_MINIO")
	if binary == "" {
		t.Skip("set ZON_TEST_MINIO to the pinned binary")
	}
	root := t.TempDir()
	env := []string{"MINIO_ROOT_USER=zon-test-user", "MINIO_ROOT_PASSWORD=zon-test-secret-local", "MINIO_BROWSER=off", "MINIO_UPDATE=off", "MINIO_ROOTDISK_THRESHOLD_SIZE=1B", "MINIO_STORAGE_CLASS_STANDARD=EC:1", "MINIO_STORAGE_CLASS_RRS=EC:1"}
	oldPort := localPort(t)
	startLocal(t, binary, env[:len(env)-2], "server", "--address", fmt.Sprintf("127.0.0.1:%d", oldPort), "--console-address", fmt.Sprintf("127.0.0.1:%d", localPort(t)), filepath.Join(root, "old"))
	client := func(p int) *minio.Client {
		c, err := minio.New(fmt.Sprintf("127.0.0.1:%d", p), &minio.Options{Creds: credentials.NewStaticV4("zon-test-user", "zon-test-secret-local", ""), Region: "us-east-1"})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	ctx := context.Background()
	old := client(oldPort)
	waitLocal(t, func() error { _, err := old.ListBuckets(ctx); return err })
	if err := old.MakeBucket(ctx, "appliance", minio.MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	bucketTags, err := tags.MapToBucketTags(map[string]string{"environment": "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := old.SetBucketTagging(ctx, "appliance", bucketTags); err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{"files/a b.txt": "first", "nested/other": "second"} {
		_, err := old.PutObject(ctx, "appliance", key, strings.NewReader(value), int64(len(value)), minio.PutObjectOptions{ContentType: "text/plain", UserMetadata: map[string]string{"test": "value"}, UserTags: map[string]string{"kind": "test"}})
		if err != nil {
			t.Fatal(err)
		}
	}
	backup := filepath.Join(root, "backup")
	if err := os.Mkdir(backup, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := ExportBlobObjects(ctx, old, backup); err != nil {
		t.Fatal(err)
	}
	if err := resetBlobObjects(ctx, old); err != nil {
		t.Fatal(err)
	}
	if err := RestoreBlobObjects(ctx, old, backup); err != nil {
		t.Fatalf("singleton blob restore: %v", err)
	}
	if err := RestoreBlobObjects(ctx, old, backup); err != nil {
		t.Fatalf("singleton blob restore retry: %v", err)
	}
	var ports, console [3]int
	var minioMembers [3]*exec.Cmd
	var minioArgs [3][]string
	var endpoints []string
	for i := range ports {
		ports[i], console[i] = localPort(t), localPort(t)
		dir := filepath.Join(root, fmt.Sprintf("disk%d", i))
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		endpoints = append(endpoints, fmt.Sprintf("http://127.0.0.1:%d%s", ports[i], dir))
	}
	for i := range ports {
		minioArgs[i] = append([]string{"server", "--address", fmt.Sprintf("127.0.0.1:%d", ports[i]), "--console-address", fmt.Sprintf("127.0.0.1:%d", console[i])}, endpoints...)
		minioMembers[i] = startLocal(t, binary, env, minioArgs[i]...)
	}
	target := client(ports[0])
	waitLocal(t, func() error { _, err := target.ListBuckets(ctx); return err })
	if err := RestoreBlobObjects(ctx, target, backup); err != nil {
		t.Fatal(err)
	}
	if err := RestoreBlobObjects(ctx, target, backup); err != nil {
		t.Fatalf("retry: %v", err)
	}
	t.Run("authoritative-drive-inventory", func(t *testing.T) {
		admin := blobAdmin{endpoint: fmt.Sprintf("127.0.0.1:%d", ports[0]), access: "zon-test-user", secret: "zon-test-secret-local", client: &http.Client{Timeout: 30 * time.Second}}
		operation, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		if err := admin.verifyDrives(operation, 3); err != nil {
			t.Fatal(err)
		}
	})
	auditAdmin := blobAdmin{endpoint: fmt.Sprintf("127.0.0.1:%d", ports[0]), access: "zon-test-user", secret: "zon-test-secret-local", client: &http.Client{Timeout: 30 * time.Second}}
	patchVersion, err := exec.Command(binary, "--version").Output()
	if err != nil {
		t.Fatal(err)
	}
	isPatched := strings.Contains(string(patchVersion), minioAuditCommit)
	t.Run("certified-read-only-audit", func(t *testing.T) {
		operation, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		err := auditAdmin.verifyRedundancy(operation, 3)
		if !isPatched {
			if err == nil || !strings.Contains(err.Error(), "reviewed dry-run audit patch") {
				t.Fatalf("unqualified provider was not rejected before scan: %v", err)
			}
			return
		}
		if err != nil {
			// A quorum-ready initial restore can leave a missing shard while
			// the last fixture member is joining. Repair, then require proof.
			if err := repairLocalBlobFixture(operation, auditAdmin); err != nil {
				t.Fatal(err)
			}
			if err := auditAdmin.verifyRedundancy(operation, 3); err != nil {
				t.Fatal(err)
			}
		}
	})
	object, err := target.GetObject(ctx, "appliance", "files/a b.txt", minio.GetObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer object.Close()
	data, err := io.ReadAll(object)
	if err != nil || string(data) != "first" {
		t.Fatalf("restored: %q %v", data, err)
	}
	restoredTags, err := target.GetBucketTagging(ctx, "appliance")
	if err != nil || restoredTags.ToMap()["environment"] != "test" {
		t.Fatalf("bucket tags not restored: %v, %v", restoredTags, err)
	}
	stat, err := target.StatObject(ctx, "appliance", "files/a b.txt", minio.StatObjectOptions{})
	if err != nil || stat.ContentType != "text/plain" || stat.Metadata.Get("X-Amz-Meta-Test") != "value" {
		t.Fatalf("metadata %v %v", stat.UserMetadata, err)
	}
	expectedObjects := map[string]string{"files/a b.txt": "first", "nested/other": "second"}
	verifyObjects := func(c *minio.Client) error {
		for key, want := range expectedObjects {
			operation, cancel := context.WithTimeout(ctx, 5*time.Second)
			object, err := c.GetObject(operation, "appliance", key, minio.GetObjectOptions{})
			if err != nil {
				cancel()
				return fmt.Errorf("read %s: %w", key, err)
			}
			contents, err := io.ReadAll(object)
			object.Close()
			cancel()
			if err != nil {
				return fmt.Errorf("read %s: %w", key, err)
			}
			if string(contents) != want {
				return fmt.Errorf("object %s content mismatch", key)
			}
		}
		return nil
	}
	t.Run("offline-member-blocks-maintenance", func(sub *testing.T) {
		if err := minioMembers[0].Process.Kill(); err != nil {
			sub.Fatal(err)
		}
		_ = minioMembers[0].Wait()
		survivor := client(ports[1])
		waitLocal(sub, func() error { return verifyObjects(survivor) })
		const key, value = "failover/drive-inventory", "acknowledged-while-member-offline"
		waitLocal(sub, func() error {
			operation, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			_, err := survivor.PutObject(operation, "appliance", key, strings.NewReader(value), int64(len(value)), minio.PutObjectOptions{})
			return err
		})
		expectedObjects[key] = value
		admin := blobAdmin{endpoint: fmt.Sprintf("127.0.0.1:%d", ports[1]), access: "zon-test-user", secret: "zon-test-secret-local", client: &http.Client{Timeout: 15 * time.Second}}
		operation, cancel := context.WithTimeout(ctx, 30*time.Second)
		if err := admin.verifyDrives(operation, 3); err == nil {
			cancel()
			sub.Fatal("provider with one missing member was accepted for maintenance")
		}
		cancel()
		minioMembers[0] = startLocal(t, binary, env, minioArgs[0]...)
		waitLocal(sub, func() error { return verifyObjects(client(ports[0])) })
		// The drive inventory is an availability observation, never proof
		// that every degraded-write shard has been reconstructed.
		sub.Log("acknowledged offline write survived; absent member rejected by drive inventory")
	})
	t.Run("healthy-drives-with-missing-shards", func(t *testing.T) {
		if !isPatched {
			t.Skip("requires the reviewed patched MinIO binary")
		}
		repairContext, stopRepair := context.WithTimeout(ctx, 90*time.Second)
		defer stopRepair()
		if err := repairLocalBlobFixture(repairContext, auditAdmin); err != nil {
			t.Fatal(err)
		}
		const key, value = "audit-test-object", "synthetic read-only audit fixture"
		if _, err := target.PutObject(ctx, "appliance", key, strings.NewReader(value), int64(len(value)), minio.PutObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		shard := func(i int) string { return filepath.Join(root, fmt.Sprintf("disk%d", i), "appliance", key, "xl.meta") }
		preserved := filepath.Join(root, "saved-audit-shard")
		if err := os.Rename(shard(0), preserved); err != nil {
			t.Fatal(err)
		}
		operation, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		// A scan with all pods and drives healthy must still reject an
		// object missing a local shard. The scan must not repair it either.
		if err := auditAdmin.verifyDrives(operation, 3); err != nil {
			t.Fatal(err)
		}
		if err := auditAdmin.verifyRedundancy(operation, 3); err == nil {
			t.Fatal("missing object shard authorized another restart")
		}
		if _, err := os.Stat(shard(0)); !os.IsNotExist(err) {
			t.Fatalf("read-only audit unexpectedly modified missing shard: %v", err)
		}
		last, err := os.ReadFile(shard(2))
		if err != nil {
			t.Fatal(err)
		}
		preservedSecond := filepath.Join(root, "saved-second-audit-shard")
		if err := os.Rename(shard(1), preservedSecond); err != nil {
			t.Fatal(err)
		}
		if err := auditAdmin.verifyRedundancy(operation, 3); err == nil {
			t.Fatal("loss of object quorum authorized another restart")
		}
		after, err := os.ReadFile(shard(2))
		if err != nil || !bytes.Equal(last, after) {
			t.Fatalf("read-only audit changed the last surviving object metadata: %v", err)
		}
		// Fault injection is confined to this disposable fixture. Restore
		// the exact original metadata to demonstrate the audit can pass.
		if err := os.Rename(preserved, shard(0)); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(preservedSecond, shard(1)); err != nil {
			t.Fatal(err)
		}
		if err := auditAdmin.verifyRedundancy(operation, 3); err != nil {
			t.Fatalf("complete shard set was not accepted: %v", err)
		}
		expectedObjects[key] = value
	})
	t.Run("sequential-member-failover", func(sub *testing.T) {
		healClient := os.Getenv("ZON_TEST_MINIO_HEAL_CLIENT")
		if healClient == "" && !isPatched {
			sub.Skip("set ZON_TEST_MINIO_HEAL_CLIENT to a compatible client with recursive healing support")
		}
		for i := range minioMembers {
			t.Logf("MinIO member %d stopped", i)
			if err := minioMembers[i].Process.Kill(); err != nil {
				t.Fatal(err)
			}
			_ = minioMembers[i].Wait()
			survivor := client(ports[(i+1)%len(ports)])
			waitLocal(t, func() error { return verifyObjects(survivor) })
			key, value := fmt.Sprintf("failover/member-%d", i), fmt.Sprintf("acknowledged-while-member-%d-offline", i)
			waitLocal(t, func() error {
				operation, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				_, err := survivor.PutObject(operation, "appliance", key, strings.NewReader(value), int64(len(value)), minio.PutObjectOptions{})
				return err
			})
			expectedObjects[key] = value
			waitLocal(t, func() error { return verifyObjects(survivor) })
			minioMembers[i] = startLocal(t, binary, env, minioArgs[i]...)
			recoveredMember := client(ports[i])
			waitLocal(t, func() error { return verifyObjects(recoveredMember) })
			// Endpoint availability alone does not prove degraded-write shards
			// have been rebuilt. Heal the test bucket and confirm the restored
			// member has its local shard metadata before the next fault.
			operation, cancel := context.WithTimeout(ctx, 90*time.Second)
			if isPatched {
				admin := auditAdmin
				admin.endpoint = fmt.Sprintf("127.0.0.1:%d", ports[i])
				if err := repairLocalBlobFixture(operation, admin); err != nil {
					cancel()
					t.Fatalf("heal member %d: %v", i, err)
				}
				if err := admin.verifyRedundancy(operation, 3); err != nil {
					cancel()
					t.Fatalf("member %d redundancy audit: %v", i, err)
				}
			} else {
				heal := exec.CommandContext(operation, healClient, "admin", "heal", "--recursive", "--force", "--json", "qualification/appliance")
				heal.Env = append(os.Environ(), "MC_CONFIG_DIR="+t.TempDir(), fmt.Sprintf("MC_HOST_qualification=http://zon-test-user:zon-test-secret-local@127.0.0.1:%d", ports[i]))
				output, err := heal.CombinedOutput()
				if err != nil {
					cancel()
					t.Fatalf("heal member %d: %v: %s", i, err, output)
				}
			}
			cancel()
			waitLocal(t, func() error {
				for key := range expectedObjects {
					if _, err := os.Stat(filepath.Join(root, fmt.Sprintf("disk%d", i), "appliance", key, "xl.meta")); err != nil {
						return err
					}
				}
				return verifyObjects(recoveredMember)
			})
			t.Logf("MinIO member %d rejoined and healed; %d objects verified", i, len(expectedObjects))
		}
	})
	reverse := filepath.Join(root, "cluster-backup")
	if err := os.Mkdir(reverse, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := ExportBlobObjects(ctx, target, reverse); err != nil {
		t.Fatal(err)
	}
	if err := resetBlobObjects(ctx, old); err != nil {
		t.Fatal(err)
	}
	if err := RestoreBlobObjects(ctx, old, reverse); err != nil {
		t.Fatal(err)
	}
	recovered, err := old.GetObject(ctx, "appliance", "nested/other", minio.GetObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.Close()
	contents, err := io.ReadAll(recovered)
	if err != nil || string(contents) != "second" {
		t.Fatalf("reverse restore: %q %v", contents, err)
	}
	if err := verifyObjects(old); err != nil {
		t.Fatal("reverse recovery lost acknowledged failover objects", err)
	}
}
