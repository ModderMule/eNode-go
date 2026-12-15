package tests

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/ory/dockertest/v3"
	"github.com/ory/dockertest/v3/docker"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// PublishedPort returns the host port of a container port, waiting until Docker has
// assigned one. dockertest reads the bindings for about a second after the start, and
// takes an empty list for an answer: Resource.GetPort then returns "", and the test
// dials port 0 until it gives up with "database not ready".
func PublishedPort(t testing.TB, pool *dockertest.Pool, resource *dockertest.Resource, id string) string {
	t.Helper()
	const wait = 30 * time.Second
	state := "not inspected"
	for deadline := time.Now().Add(wait); ; time.Sleep(100 * time.Millisecond) {
		if port := resource.GetPort(id); port != "" && port != "0" {
			return port
		}
		if time.Now().After(deadline) {
			t.Fatalf("container %s: port %s not published after %s (%s)", resource.Container.Name, id, wait, state)
		}
		c, err := pool.Client.InspectContainer(resource.Container.ID)
		if _, gone := err.(*docker.NoSuchContainer); gone {
			t.Fatalf("container %s stopped before port %s was published", resource.Container.Name, id)
		}
		if err != nil {
			state = err.Error()
			continue
		}
		state = c.State.String()
		resource.Container = c
	}
}

// ContainerReport is a container's state and the end of its log, for a failure message.
func ContainerReport(pool *dockertest.Pool, resource *dockertest.Resource) string {
	state := "unknown"
	if c, err := pool.Client.InspectContainer(resource.Container.ID); err == nil {
		state = fmt.Sprintf("%s, exit %d, OOM killed %v, ports %v", c.State.String(), c.State.ExitCode,
			c.State.OOMKilled, c.NetworkSettings.Ports)
	}
	var out bytes.Buffer
	_ = pool.Client.Logs(docker.LogsOptions{Container: resource.Container.ID, OutputStream: &out,
		ErrorStream: &out, Stdout: true, Stderr: true, Tail: "30"})
	return fmt.Sprintf("container %s: %s\nlog:\n%s", resource.Container.Name, state, out.String())
}

// RunReachable is pool.RunWithOptions for a server the test reaches through a published
// port. It returns once ready answers through that port, and replaces a container that
// never does: Docker Desktop's port forwarder now and then fails one container for as
// long as it lives, closing or holding every connection while the server answers inside.
// ready must give up on its own within a few seconds; it is called until it succeeds.
func RunReachable(t testing.TB, pool *dockertest.Pool, opts *dockertest.RunOptions,
	hcOpts func(*docker.HostConfig), port string, ready func(hostPort string) error) (*dockertest.Resource, error) {
	t.Helper()
	const (
		attempts = 3
		wait     = 2 * time.Minute
	)
	for attempt := 1; ; attempt++ {
		resource, err := pool.RunWithOptions(opts, hcOpts)
		if err != nil {
			return nil, err
		}
		err = func() error {
			var last error = fmt.Errorf("port %s not published", port)
			for deadline := time.Now().Add(wait); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
				c, err := pool.Client.InspectContainer(resource.Container.ID)
				if err != nil {
					return err
				}
				resource.Container = c
				if !c.State.Running {
					return fmt.Errorf("container stopped: %s", c.State.String())
				}
				hostPort := resource.GetPort(port)
				if hostPort == "" || hostPort == "0" {
					continue
				}
				if last = ready("127.0.0.1:" + hostPort); last == nil {
					return nil
				}
			}
			return fmt.Errorf("no answer through %s after %s: %w", port, wait, last)
		}()
		if err == nil {
			return resource, nil
		}
		report := ContainerReport(pool, resource)
		_ = pool.Purge(resource)
		if attempt == attempts {
			return nil, fmt.Errorf("%s:%s unreachable in %d containers: %w\n%s", opts.Repository, opts.Tag, attempts, err, report)
		}
		t.Logf("output: %s:%s container %d of %d unreachable (%v), starting another\n%s",
			opts.Repository, opts.Tag, attempt, attempts, err, report)
	}
}

// ServerGreets is a ready check for a server that speaks first, as MySQL, MariaDB and
// Manticore do: it answers once a connection through the port gets a byte.
func ServerGreets(hostPort string) error {
	conn, err := net.DialTimeout("tcp", hostPort, 3*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err = conn.Read(make([]byte, 1))
	return err
}

// MongoAnswers is a ready check for MongoDB: a ping through the port.
func MongoAnswers(hostPort string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := mongo.Connect(options.Client().ApplyURI("mongodb://" + hostPort + "/?directConnection=true").
		SetConnectTimeout(3 * time.Second).SetServerSelectionTimeout(3 * time.Second))
	if err != nil {
		return err
	}
	defer client.Disconnect(context.Background())
	return client.Ping(ctx, nil)
}
