package locksmith

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/locksmith-hq/locksmith-go/gateway"
	"github.com/locksmith-hq/locksmith-go/internal/segment"
)

// ApprovalStatus is where a person's approval of a call stands.
type ApprovalStatus = gateway.ApprovalStatusStatus

const (
	ApprovalWaiting  = gateway.Waiting
	ApprovalApproved = gateway.Approved
	ApprovalDenied   = gateway.Denied
	// ApprovalExpired is also the status of an approval that was used.
	ApprovalExpired = gateway.Expired
)

// maxApprovalWait is the longest the gateway holds the question open.
const maxApprovalWait = 50 * time.Second

// ApprovalStatus says whether a person approved the call that was refused with the slug `approval_required`; id is
// that Error's ApprovalID. It waits for an answer for up to wait (whole seconds, at most 50), on top of the client's time
// limit. Once it is ApprovalApproved, make exactly the same call again.
func (c *AgentClient) ApprovalStatus(ctx context.Context, id string, wait time.Duration) (ApprovalStatus, error) {
	id, err := segment.Escape(id)
	if err != nil {
		return "", err
	}
	wait = min(max(wait, 0), maxApprovalWait).Truncate(time.Second)
	path := "/v1/approvals/" + id
	if wait > 0 {
		path += "?wait=" + strconv.Itoa(int(wait.Seconds()))
	}
	var out gateway.ApprovalStatus
	if err := c.gatewaySend(ctx, call{method: http.MethodGet, path: path, wait: wait}, &out); err != nil {
		return "", err
	}
	return out.Status, nil
}
