package storage

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

type PostgreSQL struct {
	pool *pgxpool.Pool
}

func NewPostgreSQL(ctx context.Context, dsn string) (*PostgreSQL, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("connect to postgresql: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgresql: %w", err)
	}

	pg := &PostgreSQL{pool: pool}
	if err := pg.ensureSchema(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ensure schema: %w", err)
	}

	return pg, nil
}

func (p *PostgreSQL) ensureSchema(ctx context.Context) error {
	schema := `
		CREATE TABLE IF NOT EXISTS attack_logs (
			id BIGSERIAL PRIMARY KEY,
			timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			ifindex INTEGER NOT NULL,
			interface_name VARCHAR(64),
			vlan_id SMALLINT,
			attack_type VARCHAR(32) NOT NULL,
			src_mac MACADDR,
			dst_mac MACADDR,
			src_ip INET,
			dst_ip INET,
			src_port INTEGER,
			dst_port INTEGER,
			guard_type VARCHAR(16),
			pkt_len INTEGER
		);

		CREATE INDEX IF NOT EXISTS idx_attack_logs_timestamp ON attack_logs(timestamp);
		CREATE INDEX IF NOT EXISTS idx_attack_logs_src_ip ON attack_logs(src_ip);
		CREATE INDEX IF NOT EXISTS idx_attack_logs_dst_ip ON attack_logs(dst_ip);
	`

	_, err := p.pool.Exec(ctx, schema)
	return err
}

func (p *PostgreSQL) Store(ctx context.Context, log *AttackLog) error {
	query := `
		INSERT INTO attack_logs (
			timestamp, ifindex, interface_name, vlan_id, attack_type,
			src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port,
			guard_type, pkt_len
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
	`

	_, err := p.pool.Exec(ctx, query,
		log.Timestamp,
		log.Ifindex,
		log.InterfaceName,
		log.VlanID,
		log.AttackType,
		log.SrcMAC.String(),
		log.DstMAC.String(),
		log.SrcIP.String(),
		log.DstIP.String(),
		log.SrcPort,
		log.DstPort,
		log.GuardType,
		log.PktLen,
	)

	return err
}

func (p *PostgreSQL) Close() error {
	p.pool.Close()
	return nil
}
