package db

// P7 attack-surface overlay: per-asset vulnerability + chain signal, merged by the
// frontend onto the existing coverage graph. "Never probed" is already carried by
// the coverage graph's Tested flag; this adds where findings landed, how severe,
// and which assets are part of a vulnerability chain (P5).

// AssetVulnOverlay summarises the findings anchored to one asset.
type AssetVulnOverlay struct {
	Findings    int     `json:"findings"`            // distinct findings anchored to the asset
	MaxSeverity string  `json:"max_severity"`        // most severe among them ("" if none rank)
	ChainIDs    []int64 `json:"chain_ids,omitempty"` // chain findings this asset's findings belong to
}

// AttackSurfaceOverlay returns a per-asset vuln/chain overlay for a task. Keyed by
// asset id. Chain findings themselves are excluded (they have no asset anchors);
// an asset surfaces in a chain via its member findings.
func (s *AssetStore) AttackSurfaceOverlay(taskID int64) (map[int64]*AssetVulnOverlay, error) {
	rows, err := s.db.Query(`
SELECT ea.asset_id, f.id, COALESCE(f.severity,''), m.chain_finding_id
FROM findings f
JOIN exploration_anchors ea ON ea.node_id = f.node_id
LEFT JOIN finding_chain_members m ON m.member_finding_id = f.id
WHERE f.task_id = $1 AND COALESCE(f.kind,'single') <> 'chain'`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[int64]*AssetVulnOverlay{}
	// track distinct finding ids and chain ids per asset to avoid LEFT JOIN double counts
	seenFinding := map[int64]map[int64]bool{} // asset -> finding set
	seenChain := map[int64]map[int64]bool{}   // asset -> chain set
	for rows.Next() {
		var assetID, findingID int64
		var severity string
		var chainID *int64
		if err := rows.Scan(&assetID, &findingID, &severity, &chainID); err != nil {
			return nil, err
		}
		ov := out[assetID]
		if ov == nil {
			ov = &AssetVulnOverlay{}
			out[assetID] = ov
			seenFinding[assetID] = map[int64]bool{}
			seenChain[assetID] = map[int64]bool{}
		}
		if !seenFinding[assetID][findingID] {
			seenFinding[assetID][findingID] = true
			ov.Findings++
			if severityRank(severity) > severityRank(ov.MaxSeverity) {
				ov.MaxSeverity = severity
			}
		}
		if chainID != nil && !seenChain[assetID][*chainID] {
			seenChain[assetID][*chainID] = true
			ov.ChainIDs = append(ov.ChainIDs, *chainID)
		}
	}
	return out, rows.Err()
}
