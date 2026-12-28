package db

import (
	"testing"
)

func TestTaskRoleAccountsRoundTrip(t *testing.T) {
	dsn, _, err := DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	tk, err := d.CreateTaskWithOptions("authz round-trip", "goal", TaskCreateOptions{
		RoleAccounts: []TaskRoleAccountInput{
			{Role: "admin", Username: "root", Email: "a@x", Password: "pw1", Notes: "superuser",
				Origin:  "https://app.test",
				Headers: map[string]string{"Cookie": "sid=admin", "X-Role": "admin"}},
			{Role: "user", Username: "bob", Password: "pw2", Headers: map[string]string{"Cookie": "sid=user"}},
			{Role: "nohdr"}, // headers omitted → stored as {}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(tk.ID) }()

	got, err := d.ListTaskRoleAccounts(tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("want 3 accounts, got %d", len(got))
	}
	if got[0].Origin != "https://app.test" {
		t.Errorf("admin origin not round-tripped: %q", got[0].Origin)
	}
	if got[0].Role != "admin" || got[0].Headers["X-Role"] != "admin" || got[0].Password != "pw1" {
		t.Errorf("admin account not round-tripped: %+v", got[0])
	}
	if got[1].Username != "bob" || got[1].Headers["Cookie"] != "sid=user" {
		t.Errorf("user account not round-tripped: %+v", got[1])
	}
	if got[2].Role != "nohdr" || got[2].Headers == nil || len(got[2].Headers) != 0 {
		t.Errorf("empty-headers account should be an empty map: %+v", got[2])
	}
}
