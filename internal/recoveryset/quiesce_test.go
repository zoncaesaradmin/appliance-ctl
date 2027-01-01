package recoveryset

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestWriterFenceRejectsUnmanagedDeploymentsBeforeScaling(t *testing.T) {
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		command := strings.Join(args, " ")
		switch {
		case strings.Contains(command, "get hpa,cronjobs,statefulsets,daemonsets,jobs"):
			return `{"items":[]}`, nil
		case strings.Contains(command, "get deployments"):
			return `{"items":[{"metadata":{"name":"unrelated","namespace":"ace-apps"},"spec":{"replicas":2}}]}`, nil
		default:
			t.Fatalf("unexpected command: %s", command)
			return "", nil
		}
	}
	if _, err := CaptureApplicationScales(context.Background(), run, "fixture"); err == nil {
		t.Fatal("unmanaged deployment accepted")
	}
}

func TestWriterFenceRecordsExactReplicaCounts(t *testing.T) {
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		command := strings.Join(args, " ")
		switch {
		case strings.Contains(command, "get hpa,cronjobs,statefulsets,daemonsets,jobs"):
			return `{"items":[{"kind":"Job","metadata":{"namespace":"ace-app-geo"},"status":{"conditions":[{"type":"Complete","status":"True"}]}}]}`, nil
		case strings.Contains(command, "get deployments"):
			return `{"items":[{"metadata":{"name":"controlplane","namespace":"ace-control","annotations":{"meta.helm.sh/release-name":"appliance","meta.helm.sh/release-namespace":"ace-control"}},"spec":{"replicas":3}},{"metadata":{"name":"ui-server","namespace":"ace-apps","annotations":{"meta.helm.sh/release-name":"appliance-ace-apps","meta.helm.sh/release-namespace":"ace-control"}},"spec":{"replicas":0}},{"metadata":{"name":"external","namespace":"default"},"spec":{"replicas":2}}]}`, nil
		case strings.Contains(command, "get pods"):
			return `{"items":[{"metadata":{"name":"controlplane-pod","namespace":"ace-control","ownerReferences":[{"kind":"ReplicaSet"}]},"status":{"phase":"Running"}}]}`, nil
		default:
			t.Fatalf("unexpected command: %s", command)
			return "", nil
		}
	}
	scales, err := CaptureApplicationScales(context.Background(), run, "fixture")
	if err != nil || len(scales) != 2 || scales[0].Replicas != 3 || scales[1].Replicas != 0 {
		t.Fatalf("unexpected writer fence: %+v, %v", scales, err)
	}
}

func TestResumeApplicationsAttemptsAllDeployments(t *testing.T) {
	var commands []string
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		commands = append(commands, strings.Join(args, " "))
		if len(commands) == 1 {
			return "", errors.New("transient failure")
		}
		return "", nil
	}
	scales := []DeploymentScale{{Namespace: "ace-control", Name: "controlplane", Replicas: 3}, {Namespace: "ace-apps", Name: "ui-server", Replicas: 2}}
	if err := ResumeApplications(context.Background(), run, "fixture", scales); err == nil || len(commands) != 2 || !strings.Contains(commands[1], "--replicas=2") {
		t.Fatalf("resume did not attempt all deployments: %v, %v", commands, err)
	}
}

func TestVerifyApplicationFenceRequiresZeroReplicasAndNoWriters(t *testing.T) {
	for _, tc := range []struct {
		name, replicas, pods string
		wantErr              bool
	}{
		{"fenced", "0", `{"items":[]}`, false},
		{"resumed", "1", `{"items":[]}`, true},
		{"pod still running", "0", `{"items":[{"metadata":{"name":"writer","namespace":"ace-control","ownerReferences":[{"kind":"ReplicaSet"}]},"status":{"phase":"Running"}}]}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := func(_ context.Context, _ string, args ...string) (string, error) {
				command := strings.Join(args, " ")
				switch {
				case strings.Contains(command, "get hpa,cronjobs,statefulsets,daemonsets,jobs"):
					return `{"items":[]}`, nil
				case strings.Contains(command, "get deployments"):
					return `{"items":[{"metadata":{"name":"controlplane","namespace":"ace-control","annotations":{"meta.helm.sh/release-name":"appliance","meta.helm.sh/release-namespace":"ace-control"}},"spec":{"replicas":` + tc.replicas + `}}]}`, nil
				case strings.Contains(command, "get pods"):
					return tc.pods, nil
				default:
					t.Fatalf("unexpected or mutating command: %s", command)
					return "", nil
				}
			}
			if err := VerifyApplicationFence(context.Background(), run, "fixture"); (err != nil) != tc.wantErr {
				t.Fatalf("VerifyApplicationFence: %v, want error %v", err, tc.wantErr)
			}
		})
	}
}
