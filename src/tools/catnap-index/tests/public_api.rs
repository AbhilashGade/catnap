use std::fs;
use std::path::Path;

use catnap_index::extract::{Extracted, Kind, extract};
use catnap_index::{Collector, Doc, Index, PreparedDoc, Query};

fn index_file(index: &Index, root: &Path, relative: &str) {
    let path = root.join(relative);
    let metadata = fs::metadata(&path).unwrap();
    let extracted = extract(relative, &path, metadata.len()).unwrap();
    let doc = Doc::new(
        relative.to_owned(),
        metadata.len(),
        metadata.modified().ok(),
        extracted,
    )
    .unwrap();
    let mut collector = Collector::new();
    index.upsert(PreparedDoc::new(doc, &mut collector)).unwrap();
}

fn name_only(relative: &str) -> Extracted {
    Extracted {
        kind: Kind::NameOnly,
        text: relative.to_owned(),
        sheets: Vec::new(),
    }
}

#[test]
fn public_write_and_read_path_replaces_versions() {
    let temp = tempfile::tempdir().unwrap();
    fs::write(temp.path().join("notes.txt"), "Alpha paid\nfoo\nbar\n").unwrap();
    fs::write(temp.path().join("other.csv"), "id,status\n1,Overdue\n").unwrap();

    let index = Index::new();
    index_file(&index, temp.path(), "notes.txt");
    index_file(&index, temp.path(), "other.csv");

    let query = Query::new("paid", false, None, 50).unwrap();
    let reply = index.search(&query);
    assert_eq!(reply.hits.len(), 1);
    assert_eq!(reply.hits[0].at, "line 1");

    let across_lines = Query::new(r"foo\s+bar", false, None, 50).unwrap();
    assert!(index.search(&across_lines).hits.is_empty());

    let within_line = Query::new("id,status", true, None, 50).unwrap();
    assert_eq!(index.search(&within_line).hits[0].at, "row 1");

    fs::write(temp.path().join("notes.txt"), "replacement token\n").unwrap();
    index_file(&index, temp.path(), "notes.txt");
    assert!(index.search(&query).hits.is_empty());
    let replacement = Query::new("replacement", false, None, 50).unwrap();
    assert_eq!(index.search(&replacement).hits.len(), 1);

    index.remove_tree("notes.txt");
    assert!(index.search(&replacement).hits.is_empty());
    assert_eq!(index.paths(), vec!["other.csv"]);
}

#[test]
fn name_only_documents_are_searchable() {
    let index = Index::new();
    let doc = Doc::new(
        "binary/report-042.bin".to_owned(),
        123,
        None,
        name_only("binary/report-042.bin"),
    )
    .unwrap();
    index.upsert_doc(doc).unwrap();

    let name = Query::new(r"report-\d+", false, None, 50).unwrap();
    let reply = index.search(&name);
    assert_eq!(reply.hits.len(), 1);
    assert_eq!(reply.hits[0].at, "name");
    assert_eq!(reply.chunks, 1);

    let absent = Query::new("contents", false, None, 50).unwrap();
    assert!(index.search(&absent).hits.is_empty());
}
