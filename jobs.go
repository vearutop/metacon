package metacon

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/bool64/qlite"
)

// Job kinds.
const (
	kindImport = "import"
	kindFetch  = "fetch"
	kindIndex  = "index"
)

// Repeated keys of pages, MCP arguments and results.
const (
	keyCases       = "Cases"
	keyError       = "Error"
	caseKey        = "case"
	keyJobID       = "job_id"
	keyName        = "name"
	keyDescription = "description"
	keyType        = "type"
)

// Param describes a field of a data source form.
type Param struct {
	Name        string
	Label       string
	Description string // Explains the value to users and agents.
	Type        string // "string" (default), "datetime" (RFC 3339, UTC) or "enum".
	Example     string
	Enum        []string // Allowed values for Type "enum".
	Required    bool
	Multiline   bool // Shown as a textarea, for long values.
}

// Source fetches data files into a case dir, forks register their own.
type Source interface {
	Name() string
	// Description is a one-line summary shown to users and agents.
	Description() string
	// Docs is optional markdown with details, shared with agents as an MCP resource.
	Docs() string
	// Preset is the recommended import preset name for fetched files, may be empty.
	Preset() string
	Params() []Param
	// Fetch writes files into c.Dir, it must honor ctx and report progress.
	Fetch(ctx context.Context, c Case, u User, params map[string]string, p Progress) error
}

// Progress reports job progress.
type Progress interface {
	Set(done, total int64) // Total 0 means unknown.
	Message(msg string)
}

// jobProgress keeps the job state in memory and flushes it to the store at most once a second.
type jobProgress struct {
	mu    sync.Mutex
	s     *Store
	j     *Job
	flush time.Time
}

func (p *jobProgress) Set(done, total int64) {
	p.mu.Lock()
	p.j.Done, p.j.Total = done, total
	p.save(false)
	p.mu.Unlock()
}

func (p *jobProgress) Message(m string) {
	p.mu.Lock()
	p.j.Message = m
	p.save(false)
	p.mu.Unlock()
}

func (p *jobProgress) save(force bool) {
	if !force && time.Since(p.flush) < time.Second {
		return
	}

	p.flush = time.Now()

	if err := p.s.UpdateJob(*p.j); err != nil {
		log.Println("update job:", err)
	}
}

// enqueue stores a job and publishes it to the persistent queue.
func (a *App) enqueue(ctx context.Context, j Job) (int64, error) {
	id, err := a.store.CreateJob(j)
	if err != nil {
		return 0, err
	}

	if err := a.broker.Publish(context.WithoutCancel(ctx), jobTopic(j), id); err != nil {
		j, _ = a.store.JobByID(id) //nolint:errcheck // Best effort, the publish error is returned.
		j.Status, j.Error, j.FinishedAt = StatusFailed, "queue: "+err.Error(), now()
		_ = a.store.UpdateJob(j) //nolint:errcheck // Best effort, the publish error is returned.

		return id, err
	}

	return id, nil
}

func jobTopic(j Job) string {
	if j.Kind == kindFetch {
		return "fetch_" + j.Source
	}

	return j.Kind
}

// Concurrent is an optional Source interface that caps parallel fetches of the source
// across the instance, the default is Config.Workers.
type Concurrent interface {
	Concurrency() int
}

// startWorkers registers queue consumers, jobs persisted before a restart are picked up right away.
func (a *App) startWorkers(ctx context.Context) error {
	topics := map[string]bool{}

	reg := func(topic string, n int) error {
		topics[topic] = true

		return qlite.AddConsumer(a.broker, topic, func(_ context.Context, id int64) error {
			a.runJob(ctx, id)

			return nil
		}, func(o *qlite.ConsumerOptions) { o.Concurrency = n })
	}

	if err := reg(kindImport, a.cfg.importWorkers); err != nil {
		return err
	}

	if err := reg(kindIndex, a.cfg.workers); err != nil {
		return err
	}

	for name, src := range a.sources {
		n := a.cfg.workers
		if c, ok := src.(Concurrent); ok && c.Concurrency() > 0 {
			n = c.Concurrency()
		}

		if err := reg("fetch_"+name, n); err != nil {
			return err
		}
	}

	return a.requeue(ctx, topics)
}

// requeue settles jobs that wait for a worker after a restart. Their queue messages may be lost (queue file removed,
// crash before publish) or have no consumer (source removed from the config), so they are published again, a message
// that is already in the queue is harmless: whoever claims the job first runs it, the others skip it.
func (a *App) requeue(ctx context.Context, topics map[string]bool) error {
	jobs, err := a.store.QueuedJobs()
	if err != nil {
		return err
	}

	for _, j := range jobs {
		if t := jobTopic(j); topics[t] {
			if err := a.broker.Publish(ctx, t, j.ID); err != nil {
				return err
			}

			continue
		}

		j.Status, j.Error, j.FinishedAt = StatusFailed, "no worker for "+jobTopic(j)+", is the source still configured?", now()
		if err := a.store.UpdateJob(j); err != nil {
			return err
		}
	}

	return nil
}

func (a *App) runJob(ctx context.Context, id int64) {
	j, err := a.store.JobByID(id)
	if err != nil {
		log.Println("load job:", err)

		return
	}

	if ok, err := a.store.ClaimJob(id); err != nil || !ok { // Redelivered or duplicated message, the job is settled already.
		if err != nil {
			log.Println("claim job:", err)
		}

		return
	}

	j.Status, j.StartedAt = StatusRunning, now()
	p := &jobProgress{s: a.store, j: &j}
	p.save(true)

	err = a.execJob(ctx, &j, p)

	p.mu.Lock()
	defer p.mu.Unlock()

	j.FinishedAt = now()

	switch {
	case err == nil:
		j.Status = StatusDone
	case ctx.Err() != nil:
		j.Status, j.Error = StatusCanceled, err.Error()
	default:
		j.Status, j.Error = StatusFailed, err.Error()
	}

	p.save(true)

	if c, err := a.store.CaseByID(j.CaseID); err == nil {
		a.refreshSize(c)
	}
}

func (a *App) execJob(ctx context.Context, j *Job, p Progress) error {
	c, err := a.store.CaseByID(j.CaseID)
	if err != nil {
		return err
	}

	switch j.Kind {
	case kindImport:
		return a.runImport(ctx, c, j, p)
	case kindIndex:
		return a.runIndex(ctx, c, j)
	case kindFetch:
		src, ok := a.sources[j.Source]
		if !ok {
			return fmt.Errorf("unknown source %q", j.Source)
		}

		u, err := a.store.UserByID(j.UserID)
		if err != nil {
			return err
		}

		var params map[string]string
		if err := json.Unmarshal([]byte(j.ParamsJSON), &params); err != nil {
			return err
		}

		return src.Fetch(ctx, c, u, params, p)
	}

	return fmt.Errorf("unknown job kind %q", j.Kind)
}
