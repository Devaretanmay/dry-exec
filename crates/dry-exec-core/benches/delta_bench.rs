use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use dry_exec_core::delta::FsSnapshot;
use std::hint::black_box;

fn bench_state_delta_fs_diff(c: &mut Criterion) {
    let mut group = c.benchmark_group("state_delta_fs_diff");

    for size_kb in [4usize, 64, 512] {
        let baseline_dir = tempfile::tempdir().expect("baseline tempdir");
        let mutated_dir = tempfile::tempdir().expect("mutated tempdir");
        let data = vec![0xAAu8; size_kb * 1024];
        std::fs::write(baseline_dir.path().join("payload.bin"), &data).expect("write baseline");

        let mut modified = data;
        modified[0] = 0x55;
        let mid = modified.len() / 2;
        modified[mid] = 0x55;
        std::fs::write(mutated_dir.path().join("payload.bin"), &modified).expect("write mutated");

        let snapshot = FsSnapshot::capture(baseline_dir.path()).expect("capture baseline");

        group.bench_with_input(
            BenchmarkId::new("compute_delta_at", format!("{size_kb}KB")),
            &(snapshot, mutated_dir),
            |b, (snap, curr)| {
                b.iter(|| snap.compute_delta_at(black_box(curr.path())).expect("diff"));
            },
        );
    }

    group.finish();
}

criterion_group!(benches, bench_state_delta_fs_diff);
criterion_main!(benches);
