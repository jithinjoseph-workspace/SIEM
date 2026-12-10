//! Machine-learning algorithms (shared by ndr-engine ml/ and siem-api ueba_users.rs), own implementations (no ML library): robust scaling, isolation
//! forest (unsupervised anomaly detection, Liu, Ting & Zhou 2008), k-means++ with the number of
//! groups chosen by silhouette and DBSCAN (unsupervised clustering), logistic regression
//! (supervised). Deterministic: every random choice comes from a seed, so the same data gives the
//! same result on every run and every engine.

use rand::{rngs::StdRng, Rng, SeedableRng};

/// Per-column median and spread (1.4826 × median absolute deviation, at least `floor[col]`), and
/// every row as robust z-scores: (x − median) / spread. A median-based scale is not moved by the
/// outliers it is meant to find, as a mean and standard deviation would be.
pub fn robust_scale(rows: &[Vec<f64>], floor: &[f64]) -> (Vec<Vec<f64>>, Vec<(f64, f64)>) {
    let dims = floor.len();
    let stats: Vec<(f64, f64)> = (0..dims)
        .map(|d| {
            let col: Vec<f64> = rows.iter().map(|r| r[d]).collect();
            let med = median(&col);
            let mad = median(&col.iter().map(|x| (x - med).abs()).collect::<Vec<_>>());
            (med, (1.4826 * mad).max(floor[d]))
        })
        .collect();
    let z = rows.iter().map(|r| r.iter().zip(&stats).map(|(x, (m, s))| (x - m) / s).collect()).collect();
    (z, stats)
}

pub fn median(v: &[f64]) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let n = s.len();
    if n % 2 == 1 { s[n / 2] } else { (s[n / 2 - 1] + s[n / 2]) / 2.0 }
}

/// Average path length of an unsuccessful search in a binary search tree of `n` points: the
/// normaliser of the isolation forest's path lengths.
fn c(n: usize) -> f64 {
    match n {
        0 | 1 => 0.0,
        2 => 1.0,
        _ => {
            let n = n as f64;
            2.0 * ((n - 1.0).ln() + 0.577_215_664_9) - 2.0 * (n - 1.0) / n
        }
    }
}

enum Node {
    Leaf(usize),
    Split { dim: usize, at: f64, left: Box<Node>, right: Box<Node> },
}

/// Isolation forest: random trees that split on a random column at a random value. An unusual
/// point is cut off from the rest in few splits, so its average depth is short.
pub struct IsolationForest {
    trees: Vec<Node>,
    sample: usize,
}

impl IsolationForest {
    pub fn fit(data: &[Vec<f64>], trees: usize, sample: usize, seed: u64) -> Self {
        let mut rng = StdRng::seed_from_u64(seed);
        let sample = sample.min(data.len()).max(1);
        let limit = (sample as f64).log2().ceil() as usize;
        let trees = (0..trees)
            .map(|_| {
                let pick: Vec<&[f64]> = rand::seq::index::sample(&mut rng, data.len(), sample).into_iter().map(|i| data[i].as_slice()).collect();
                build(&pick, 0, limit, &mut rng)
            })
            .collect();
        Self { trees, sample }
    }

    /// 0..1: about 0.5 or below is ordinary, towards 1 is ever more isolated.
    pub fn score(&self, x: &[f64]) -> f64 {
        if self.trees.is_empty() {
            return 0.0;
        }
        let mean = self.trees.iter().map(|t| path(t, x, 0)).sum::<f64>() / self.trees.len() as f64;
        let norm = c(self.sample);
        if norm == 0.0 { 0.0 } else { 2f64.powf(-mean / norm) }
    }
}

fn build(points: &[&[f64]], depth: usize, limit: usize, rng: &mut StdRng) -> Node {
    if depth >= limit || points.len() <= 1 {
        return Node::Leaf(points.len());
    }
    let dims = points[0].len();
    // columns that still vary among these points; none left: they cannot be told apart
    let varying: Vec<(usize, f64, f64)> = (0..dims)
        .filter_map(|d| {
            let (lo, hi) = points.iter().fold((f64::MAX, f64::MIN), |(lo, hi), p| (lo.min(p[d]), hi.max(p[d])));
            (hi > lo).then_some((d, lo, hi))
        })
        .collect();
    if varying.is_empty() {
        return Node::Leaf(points.len());
    }
    let (dim, lo, hi) = varying[rng.gen_range(0..varying.len())];
    let at = rng.gen_range(lo..hi);
    let (l, r): (Vec<&[f64]>, Vec<&[f64]>) = points.iter().partition(|p| p[dim] < at);
    Node::Split { dim, at, left: Box::new(build(&l, depth + 1, limit, rng)), right: Box::new(build(&r, depth + 1, limit, rng)) }
}

fn path(node: &Node, x: &[f64], depth: usize) -> f64 {
    match node {
        Node::Leaf(n) => depth as f64 + c(*n),
        Node::Split { dim, at, left, right } => path(if x[*dim] < *at { left } else { right }, x, depth + 1),
    }
}

fn dist2(a: &[f64], b: &[f64]) -> f64 {
    a.iter().zip(b).map(|(x, y)| (x - y) * (x - y)).sum()
}

/// k-means with k-means++ starting points: (centroids, the group of each row).
pub fn kmeans(data: &[Vec<f64>], k: usize, seed: u64) -> (Vec<Vec<f64>>, Vec<usize>) {
    let mut rng = StdRng::seed_from_u64(seed);
    let k = k.clamp(1, data.len().max(1));
    let mut centroids = vec![data[rng.gen_range(0..data.len())].clone()];
    while centroids.len() < k {
        let d: Vec<f64> = data.iter().map(|p| centroids.iter().map(|c| dist2(p, c)).fold(f64::MAX, f64::min)).collect();
        let total: f64 = d.iter().sum();
        if total == 0.0 {
            break; // fewer distinct points than k
        }
        let mut t = rng.gen_range(0.0..total);
        let i = d.iter().position(|w| { t -= w; t <= 0.0 }).unwrap_or(data.len() - 1);
        centroids.push(data[i].clone());
    }
    let mut labels = vec![0; data.len()];
    for _ in 0..100 {
        let mut changed = false;
        for (i, p) in data.iter().enumerate() {
            let best = nearest(p, &centroids);
            if best != labels[i] {
                labels[i] = best;
                changed = true;
            }
        }
        for (j, c) in centroids.iter_mut().enumerate() {
            let members: Vec<&Vec<f64>> = data.iter().zip(&labels).filter(|(_, l)| **l == j).map(|(p, _)| p).collect();
            if !members.is_empty() {
                *c = (0..c.len()).map(|d| members.iter().map(|m| m[d]).sum::<f64>() / members.len() as f64).collect();
            }
        }
        if !changed {
            break;
        }
    }
    (centroids, labels)
}

pub fn nearest(p: &[f64], centroids: &[Vec<f64>]) -> usize {
    centroids
        .iter()
        .enumerate()
        .map(|(j, c)| (j, dist2(p, c)))
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(j, _)| j)
        .unwrap_or(0)
}

/// Mean silhouette (−1..1, higher = better separated groups) over at most `max` rows.
fn silhouette(data: &[Vec<f64>], labels: &[usize], k: usize, max: usize) -> f64 {
    let n = data.len().min(max);
    let mut total = 0.0;
    for i in 0..n {
        let mut sum = vec![0.0; k];
        let mut cnt = vec![0usize; k];
        for j in 0..n {
            if i != j {
                sum[labels[j]] += dist2(&data[i], &data[j]).sqrt();
                cnt[labels[j]] += 1;
            }
        }
        let own = labels[i];
        if cnt[own] == 0 {
            continue; // alone in its group: silhouette 0
        }
        let a = sum[own] / cnt[own] as f64;
        let b = (0..k).filter(|&g| g != own && cnt[g] > 0).map(|g| sum[g] / cnt[g] as f64).fold(f64::MAX, f64::min);
        if b < f64::MAX {
            total += (b - a) / a.max(b).max(f64::MIN_POSITIVE);
        }
    }
    total / n.max(1) as f64
}

/// k-means for each k in 2..=kmax, keeping the one with the best silhouette; one group for fewer
/// than 10 rows. The silhouette is measured on the first `sample` rows (its cost grows with the square).
pub fn best_kmeans(data: &[Vec<f64>], kmax: usize, sample: usize, seed: u64) -> (Vec<Vec<f64>>, Vec<usize>) {
    if data.len() < 10 {
        return kmeans(data, 1, seed);
    }
    (2..=kmax.min(data.len() - 1))
        .map(|k| {
            let (c, l) = kmeans(data, k, seed);
            let s = silhouette(data, &l, c.len(), sample);
            (s, c, l)
        })
        .max_by(|a, b| a.0.total_cmp(&b.0))
        .map(|(_, c, l)| (c, l))
        .unwrap_or_else(|| kmeans(data, 1, seed))
}

/// DBSCAN: points with at least `min_pts` neighbours within `eps` (themselves included) are cores;
/// a group is cores reachable from one another plus their neighbours. −1 = no group (noise).
pub fn dbscan(data: &[Vec<f64>], eps: f64, min_pts: usize) -> Vec<i32> {
    let eps2 = eps * eps;
    let neighbours: Vec<Vec<usize>> = data.iter().map(|p| (0..data.len()).filter(|&j| dist2(p, &data[j]) <= eps2).collect()).collect();
    let mut label = vec![-1i32; data.len()];
    let mut next = 0;
    for i in 0..data.len() {
        if label[i] != -1 || neighbours[i].len() < min_pts {
            continue;
        }
        label[i] = next;
        let mut queue = neighbours[i].clone();
        while let Some(j) = queue.pop() {
            if label[j] == -1 {
                label[j] = next;
                if neighbours[j].len() >= min_pts {
                    queue.extend(neighbours[j].iter().copied().filter(|&k| label[k] == -1));
                }
            }
        }
        next += 1;
    }
    label
}

/// Logistic regression with L2 regularisation, trained by gradient descent on standardised
/// columns: P(label 1 | x). Supervised: it learns from labelled examples.
pub struct Logistic {
    weights: Vec<f64>,
    bias: f64,
    stats: Vec<(f64, f64)>,
}

impl Logistic {
    pub fn fit(x: &[Vec<f64>], y: &[f64], l2: f64, epochs: usize) -> Self {
        let dims = x.first().map_or(0, |r| r.len());
        let stats: Vec<(f64, f64)> = (0..dims)
            .map(|d| {
                let n = x.len() as f64;
                let mean = x.iter().map(|r| r[d]).sum::<f64>() / n;
                let sd = (x.iter().map(|r| (r[d] - mean).powi(2)).sum::<f64>() / n).sqrt();
                (mean, if sd > 1e-9 { sd } else { 1.0 })
            })
            .collect();
        let xs: Vec<Vec<f64>> = x.iter().map(|r| r.iter().zip(&stats).map(|(v, (m, s))| (v - m) / s).collect()).collect();
        let (mut w, mut b) = (vec![0.0; dims], 0.0);
        let n = xs.len().max(1) as f64;
        for _ in 0..epochs {
            let mut gw = vec![0.0; dims];
            let mut gb = 0.0;
            for (r, t) in xs.iter().zip(y) {
                let e = sigmoid(dot(&w, r) + b) - t;
                gw.iter_mut().zip(r).for_each(|(g, v)| *g += e * v);
                gb += e;
            }
            w.iter_mut().zip(&gw).for_each(|(wi, g)| *wi -= 0.5 * (g / n + l2 * *wi));
            b -= 0.5 * gb / n;
        }
        Self { weights: w, bias: b, stats }
    }

    pub fn predict(&self, x: &[f64]) -> f64 {
        let xs: Vec<f64> = x.iter().zip(&self.stats).map(|(v, (m, s))| (v - m) / s).collect();
        sigmoid(dot(&self.weights, &xs) + self.bias)
    }

    /// Weight of each (standardised) column: positive pushes towards label 1.
    pub fn weights(&self) -> &[f64] {
        &self.weights
    }
}

fn sigmoid(z: f64) -> f64 {
    1.0 / (1.0 + (-z).exp())
}

fn dot(a: &[f64], b: &[f64]) -> f64 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dbscan_groups_close_points_and_leaves_noise() {
        let data = vec![vec![0.0, 0.0], vec![0.5, 0.0], vec![0.0, 0.5], vec![10.0, 10.0], vec![10.4, 10.0], vec![50.0, 0.0]];
        let l = dbscan(&data, 1.0, 2);
        assert_eq!(l[0], l[1]);
        assert_eq!(l[0], l[2]);
        assert_eq!(l[3], l[4]);
        assert_ne!(l[0], l[3]);
        assert_eq!(l[5], -1, "alone: noise");
    }

    #[test]
    fn logistic_learns_a_separable_rule() {
        // label 1 when the first column is high; the second is noise
        let x: Vec<Vec<f64>> = (0..100).map(|i| vec![(i % 10) as f64, ((i * 7) % 5) as f64]).collect();
        let y: Vec<f64> = x.iter().map(|r| if r[0] >= 5.0 { 1.0 } else { 0.0 }).collect();
        let m = Logistic::fit(&x, &y, 0.01, 500);
        assert!(m.predict(&[9.0, 2.0]) > 0.9);
        assert!(m.predict(&[0.0, 2.0]) < 0.1);
        assert!(m.weights()[0] > m.weights()[1].abs() * 3.0, "the real signal weighs most");
    }

    /// 200 ordinary points around (0, 0) and one far away.
    fn cloud() -> Vec<Vec<f64>> {
        let mut rng = StdRng::seed_from_u64(7);
        let mut v: Vec<Vec<f64>> = (0..200).map(|_| vec![rng.gen_range(-1.0..1.0), rng.gen_range(-1.0..1.0)]).collect();
        v.push(vec![9.0, 9.0]);
        v
    }

    #[test]
    fn isolation_forest_scores_the_outlier_highest() {
        let data = cloud();
        let f = IsolationForest::fit(&data, 100, 256, 1);
        let out = f.score(&data[200]);
        let typical = f.score(&[0.0, 0.0]);
        assert!(out > 0.7, "outlier {out}");
        assert!(typical < 0.5, "ordinary {typical}");
        assert!(data[..200].iter().all(|p| f.score(p) < out), "nothing scores above the outlier");
        assert_eq!(out, IsolationForest::fit(&data, 100, 256, 1).score(&data[200]), "same seed, same result");
    }

    #[test]
    fn identical_points_cannot_be_isolated() {
        let data = vec![vec![1.0, 1.0]; 50];
        let f = IsolationForest::fit(&data, 10, 32, 1);
        assert!((f.score(&[1.0, 1.0]) - 0.5).abs() < 1e-9, "exactly the neutral 0.5");
    }

    #[test]
    fn kmeans_finds_three_groups() {
        let mut rng = StdRng::seed_from_u64(3);
        let mut data = Vec::new();
        for (cx, cy) in [(0.0, 0.0), (10.0, 0.0), (0.0, 10.0)] {
            for _ in 0..40 {
                data.push(vec![cx + rng.gen_range(-0.5..0.5), cy + rng.gen_range(-0.5..0.5)]);
            }
        }
        let (c, l) = best_kmeans(&data, 6, 500, 1);
        assert_eq!(c.len(), 3, "silhouette picks 3");
        for g in 0..3 {
            let first = l[g * 40];
            assert!(l[g * 40..(g + 1) * 40].iter().all(|x| *x == first), "each true group in one cluster");
        }
        assert_eq!(best_kmeans(&data[..5], 6, 500, 1).0.len(), 1, "too few rows: one group");
    }

    #[test]
    fn robust_scale_ignores_the_outlier_and_keeps_a_floor() {
        let rows: Vec<Vec<f64>> = (0..9).map(|i| vec![i as f64, 5.0]).chain([vec![1000.0, 5.0]]).collect();
        let (z, stats) = robust_scale(&rows, &[0.5, 0.5]);
        assert_eq!(stats[0].0, 4.5, "median, not pulled up by 1000");
        assert!(z[9][0] > 100.0);
        assert_eq!(stats[1], (5.0, 0.5), "a constant column gets the floor, not 0");
        assert_eq!(z[0][1], 0.0);
    }
}
