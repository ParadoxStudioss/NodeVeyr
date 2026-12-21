package updater

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"time"
)

// ReadMigrationHistory uses the provider-pinned Node/SQLite runtime and a
// read-only database handle. It is independent of the candidate Panel bundle.
func ReadMigrationHistory(ctx context.Context, database string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	const script = `const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync(process.argv[1],{readOnly:true});try{const rows=d.prepare('SELECT version,digest FROM app_migrations ORDER BY version').all();const q=d.prepare('PRAGMA quick_check').get();if(rows.length<1||rows.length>10000||q.quick_check!=='ok'||rows.some((r,i)=>r.version!==i+1||!(/^[a-f0-9]{64}$/).test(r.digest)))process.exit(1);process.stdout.write(JSON.stringify(rows.map(r=>r.version+'.'+r.digest)));}finally{d.close();}`
	cmd := exec.CommandContext(ctx, "node", "-e", script, database)
	cmd.Env = []string{"NODE_ENV=production", "TZ=UTC"}
	output, err := cmd.Output()
	if err != nil {
		return nil, errors.New("database schema or integrity check failed")
	}
	var history []string
	if err = json.Unmarshal(output, &history); err != nil {
		return nil, err
	}
	return history, nil
}
