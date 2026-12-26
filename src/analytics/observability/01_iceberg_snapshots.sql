-- Lịch sử các Snapshot và biến động số bản ghi / file Parquet trên tầng Gold
SELECT committed_at,
    snapshot_id,
    parent_id,
    operation,
    element_at(summary, 'added-records') AS added_records,
    element_at(summary, 'deleted-records') AS deleted_records,
    element_at(summary, 'total-records') AS total_records,
    element_at(summary, 'added-data-files') AS added_files,
    element_at(summary, 'total-data-files') AS total_files
FROM iceberg.gold."fact_flows$snapshots"
ORDER BY committed_at DESC