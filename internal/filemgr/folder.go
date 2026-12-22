package filemgr

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"path"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Requests limited to one folder of the home: the file manager of an FTP
// login. The panel names the folder (Request.Folder, or FolderHeader on a
// transfer) after checking it against the FTP server's own list. The folder
// is opened as a root of its own, so neither ".." nor a link leads out of
// it, and only folderOps are allowed. "." is the whole home, where the
// server's own folders stay protected.

// folderOps are all a request limited to a folder may do. Jobs, the trash,
// uploads in parts, archives, links and permissions stay with the
// account's owner.
var folderOps = []string{"list", "info", "read", "write", "new-file", "mkdir", "rename", "delete"}

const (
	// FolderHeader is the folder of the home a Web Disk or FTP login is
	// limited to. On a transfer, the header being there at all limits it;
	// "" is then the whole home.
	FolderHeader = "X-Coco-Folder"
	// FolderQuotaHeader is the login's own quota in bytes, on a transfer
	// limited to a folder; none or 0 is none.
	FolderQuotaHeader = "X-Coco-Folder-Quota"
	// quotaTime is how long a folder is measured before something is
	// written to it.
	quotaTime = 20 * time.Second
)

// within is the manager of one folder of the home, and what closes it.
func (m *Manager) within(folder string) (*Manager, func(), error) {
	f, err := Clean(folder)
	if err != nil {
		return nil, nil, err
	}
	if f == "." {
		return m, func() {}, nil
	}
	sub, err := m.root.OpenRoot(f)
	if err != nil {
		return nil, nil, fail(CodeNotFound, "the folder of this login, %s, does not exist", shown(f))
	}
	return &Manager{root: sub, home: m.home + "/" + f, limited: true}, func() { _ = sub.Close() }, nil
}

// folderOp does one operation for a login limited to a folder. wait is
// false for Run, which waits for anything however long it takes.
func (s *Server) folderOp(ctx context.Context, r *Request, wait bool) (*Reply, error) {
	if !slices.Contains(folderOps, r.Op) {
		return nil, fail(CodeDenied, "a login limited to a folder cannot do %q", r.Op)
	}
	m, done, err := s.m.within(r.Folder)
	if err != nil {
		return nil, err
	}
	switch r.Op {
	case "delete":
		return s.folderDelete(ctx, m, done, r, wait)
	case "write":
		if _, err := m.quotaRoom(ctx, r.QuotaBytes, int64(base64.StdEncoding.DecodedLen(len(r.ContentB64)))); err != nil {
			done()
			return nil, err
		}
	}
	defer done()
	res, err := s.quick(ctx, m, r)
	return &Reply{Result: res}, err
}

// folderDelete deletes for good, as FTP does: a trash of the login's own
// would lie inside its folder, which may be a site anyone can read. It is a
// job, so a large folder is deleted to the end even when the request ends;
// the folder stays open until then.
func (s *Server) folderDelete(ctx context.Context, m *Manager, done func(), r *Request, wait bool) (*Reply, error) {
	release := sync.OnceFunc(done)
	srcs := r.sources()
	run := func(ctx context.Context, p *Progress) (any, error) {
		defer release()
		return m.Delete(ctx, srcs, true, p)
	}
	if !wait {
		res, err := run(ctx, nil)
		return &Reply{Result: res}, err
	}
	// The owner's list of jobs shows the path from the home.
	shownAs := Request{Op: r.Op, Wait: int(maxWait / time.Second)}
	if len(srcs) > 0 {
		shownAs.Path = path.Join(r.Folder, srcs[0])
	}
	rep, err := s.runJob(ctx, &shownAs, work{limit: jobTime, run: run})
	if rep == nil || rep.Job == nil {
		release() // finished, or never started
	}
	return rep, err
}

// quotaRoom checks that size more bytes fit in a login's own quota (0 is
// none), and says how many do; -1 is no limit. The folder is measured as
// the quota counts it.
func (m *Manager) quotaRoom(ctx context.Context, quota, size int64) (int64, error) {
	if quota <= 0 {
		return -1, nil
	}
	ctx, cancel := context.WithTimeout(ctx, quotaTime)
	defer cancel()
	use, err := m.Usage(ctx, ".", nil)
	if err != nil {
		return 0, err
	}
	if use.Truncated {
		return 0, fail(CodeBusy, "the folder is too large to measure against this login's quota in time; send the file over FTP")
	}
	left := quota - use.Bytes
	if size > left {
		return 0, fail(CodeNoSpace, "this login's quota of %d MiB has no room for this", quota>>20)
	}
	return left, nil
}

// quotaReader ends a body that goes past what a quota leaves.
type quotaReader struct {
	r    io.Reader
	left int64
}

func (c *quotaReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	if c.left -= int64(n); c.left < 0 {
		return n, fail(CodeNoSpace, "this login's quota has no room for this file")
	}
	return n, err
}

// transferRoot is the manager a transfer works on: the home, or the folder
// FolderHeader names.
func (s *Server) transferRoot(r *http.Request) (m *Manager, done func(), limited bool, err error) {
	if _, ok := r.Header[FolderHeader]; !ok {
		return s.m, func() {}, false, nil
	}
	m, done, err = s.m.within(r.Header.Get(FolderHeader))
	return m, done, true, err
}

// folderQuota is the quota a transfer limited to a folder carries.
func folderQuota(r *http.Request) int64 {
	q, err := strconv.ParseInt(r.Header.Get(FolderQuotaHeader), 10, 64)
	if err != nil || q < 0 {
		return 0
	}
	return q
}
