package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// TaskRoleAccountInput is one per-task role account supplied at task creation
// (P2 authorization-matrix testing). Headers are the ready auth material (cookie,
// Authorization, X-Api-Key, …) the agent replays requests with; username/email +
// password are available to the agent for a login flow when a role needs a fresh
// session. role is a human label (e.g. admin, user, tenantA).
type TaskRoleAccountInput struct {
	Role     string            `json:"role"`
	Username string            `json:"username"`
	Email    string            `json:"email"`
	Password string            `json:"password"`
	Notes    string            `json:"notes"`
	Origin   string            `json:"origin"`
	Headers  map[string]string `json:"headers"`
}

// TaskRoleAccount is a stored role account row.
type TaskRoleAccount struct {
	ID       int64             `json:"id"`
	Role     string            `json:"role"`
	Username string            `json:"username"`
	Email    string            `json:"email"`
	Password string            `json:"password"`
	Notes    string            `json:"notes"`
	Origin   string            `json:"origin"`
	Headers  map[string]string `json:"headers"`
}

// insertTaskRoleAccounts writes a task's role accounts in the creation tx.
func insertTaskRoleAccounts(tx *sql.Tx, taskID int64, accounts []TaskRoleAccountInput) error {
	for _, a := range accounts {
		hdr := a.Headers
		if hdr == nil {
			hdr = map[string]string{}
		}
		hj, err := json.Marshal(hdr)
		if err != nil {
			return fmt.Errorf("marshal role %q headers: %w", a.Role, err)
		}
		if _, err := tx.Exec(`
INSERT INTO task_role_accounts(task_id, role, username, email, password, notes, origin, headers)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			taskID, strings.TrimSpace(a.Role), strings.TrimSpace(a.Username), strings.TrimSpace(a.Email),
			a.Password, strings.TrimSpace(a.Notes), strings.TrimSpace(a.Origin), hj); err != nil {
			return fmt.Errorf("insert role account %q: %w", a.Role, err)
		}
	}
	return nil
}

// ListTaskRoleAccounts returns a task's role accounts in creation order.
func (d *DB) ListTaskRoleAccounts(taskID int64) ([]TaskRoleAccount, error) {
	rows, err := d.Query(`
SELECT id, role, username, email, password, notes, origin, headers
FROM task_role_accounts WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskRoleAccount
	for rows.Next() {
		var a TaskRoleAccount
		var hj []byte
		if err := rows.Scan(&a.ID, &a.Role, &a.Username, &a.Email, &a.Password, &a.Notes, &a.Origin, &hj); err != nil {
			return nil, err
		}
		if len(hj) > 0 {
			_ = json.Unmarshal(hj, &a.Headers)
		}
		if a.Headers == nil {
			a.Headers = map[string]string{}
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
