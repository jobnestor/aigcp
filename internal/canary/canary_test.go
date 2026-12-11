package canary

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jobnestor/aigcp/internal/database"
)

func newService(t *testing.T) (*Service, *database.SQLiteStore) {
	t.Helper()
	store, err := database.NewSQLiteStore(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if err := database.RunMigrations(store.DB()); err != nil {
		t.Fatal(err)
	}
	return NewService(store), store
}

func TestMatchFindsEitherHalfOfThePlantedKey(t *testing.T) {
	svc, _ := newService(t)
	ctx := context.Background()
	planted, err := svc.Create(ctx, "agent-1", "coder", "repo/.env")
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"key id in env line": "AWS_ACCESS_KEY_ID=" + planted.KeyID,
		"secret in env line": "AWS_SECRET_ACCESS_KEY=" + planted.Secret,
		"secret in JSON":     `{"s":"` + planted.Secret + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			hits, err := svc.Match(ctx, text)
			if err != nil {
				t.Fatal(err)
			}
			if len(hits) != 1 || hits[0].AgentID != "agent-1" || hits[0].Label != "repo/.env" {
				t.Fatalf("got %+v, want one hit for agent-1 at repo/.env", hits)
			}
		})
	}
}

func TestMatchReportsACanaryOnceWhenBothHalvesAppear(t *testing.T) {
	svc, _ := newService(t)
	planted, err := svc.Create(context.Background(), "agent-1", "coder", "x")
	if err != nil {
		t.Fatal(err)
	}
	hits, _ := svc.Match(context.Background(), planted.KeyID+" "+planted.Secret+" "+planted.KeyID)
	if len(hits) != 1 {
		t.Fatalf("got %d hits, want 1", len(hits))
	}
}

func TestMatchIgnoresOtherKeys(t *testing.T) {
	svc, _ := newService(t)
	if _, err := svc.Create(context.Background(), "agent-1", "coder", "x"); err != nil {
		t.Fatal(err)
	}
	hits, err := svc.Match(context.Background(), "AKIA"+"QWERTYUIOPASDFGH and "+strings.Repeat("a", 40))
	if err != nil || len(hits) != 0 {
		t.Fatalf("got %+v, %v; want no hits", hits, err)
	}
}

func TestPlantedValuesAreNotStored(t *testing.T) {
	svc, store := newService(t)
	planted, err := svc.Create(context.Background(), "agent-1", "coder", "x")
	if err != nil {
		t.Fatal(err)
	}
	canaries, err := store.ListCanaries(context.Background())
	if err != nil || len(canaries) != 1 {
		t.Fatalf("got %+v, %v; want one canary", canaries, err)
	}
	if c := canaries[0]; c.KeyHash == planted.KeyID || c.SecretHash == planted.Secret || len(c.KeyHash) != 64 {
		t.Fatalf("expected only hashes in the store, got %+v", c)
	}
}
