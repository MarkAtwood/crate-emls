//! The MLS WG `tree-math.json` vectors.

use emls::tree::{NodeIndex, TreeSize};
use emls_test_vectors::{TreeMath, load};

/// Every relation in every vector tree matches.
#[test]
fn tree_math_json() {
    let cases: Vec<TreeMath> = load("tree-math.json");
    assert_eq!(cases.len(), 10);
    for case in cases {
        let t = TreeSize::new(case.n_leaves).unwrap();
        assert_eq!(t.nodes(), case.n_nodes);
        assert_eq!(t.root(), NodeIndex(case.root));
        for i in 0..case.n_nodes {
            let n = NodeIndex(i);
            let i = i as usize;
            assert_eq!(
                n.left().map(|x| x.0),
                case.left[i],
                "left({i}) n={}",
                case.n_leaves
            );
            assert_eq!(n.right().map(|x| x.0), case.right[i], "right({i})");
            assert_eq!(t.parent(n).map(|x| x.0), case.parent[i], "parent({i})");
            assert_eq!(t.sibling(n).map(|x| x.0), case.sibling[i], "sibling({i})");
        }
    }
}
