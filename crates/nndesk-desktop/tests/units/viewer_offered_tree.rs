//!
//! @author kongweiguang

use std::sync::Arc;

use nndesk_infrastructure::platform::virtual_file_source::{
    VirtualFileChunkSource, VirtualFileError,
};
use nndesk_protocol::VirtualClipboardTreeEntry;

use super::{save_offered_tree, summarize_offered_tree};
use crate::virtual_clip_bridge::build_tree_virtual_descriptors;

/// 构造目录树测试条目。
fn tree_entry(relative_path: &str, is_dir: bool, size_bytes: u64) -> VirtualClipboardTreeEntry {
    VirtualClipboardTreeEntry {
        relative_path: relative_path.to_owned(),
        remote_path: if is_dir {
            String::new()
        } else {
            format!("/remote/{relative_path}")
        },
        is_dir,
        size_bytes,
        modified_unix_secs: None,
    }
}

/// 从测试条目构建完整描述符列表。
fn descriptors(
    entries: &[VirtualClipboardTreeEntry],
) -> Vec<nndesk_infrastructure::platform::virtual_file_source::VirtualFileDescriptor> {
    build_tree_virtual_descriptors(entries).0
}

/// 单文件复制：顶层普通文件照常产生文件摘要与字节总数。
#[test]
fn summary_single_file_shows_pill() {
    let entries = [tree_entry("note.txt", false, 123)];
    let summary = summarize_offered_tree(7, &descriptors(&entries)).expect("single file summary");
    assert_eq!(summary.offer_id, 7);
    assert_eq!(summary.file_count, 1);
    assert_eq!(summary.primary_file_name, "note.txt");
    assert_eq!(summary.total_bytes, 123);
}

/// 纯目录复制（目录内含嵌套文件）：顶层文件夹必须产生摘要，不再因 `files` 槽位为空被过滤。
#[test]
fn summary_directory_with_nested_files_shows_pill() {
    let entries = [
        tree_entry("folder", true, 0),
        tree_entry("folder/a.txt", false, 10),
        tree_entry("folder/sub/b.txt", false, 20),
    ];
    let summary =
        summarize_offered_tree(8, &descriptors(&entries)).expect("directory tree summary");
    assert_eq!(summary.file_count, 1);
    assert_eq!(summary.primary_file_name, "folder");
    assert_eq!(summary.total_bytes, 30);
}

/// 空目录复制：单个空文件夹也必须产生可见摘要（`total_bytes = 0`，不触发 size 后缀）。
#[test]
fn summary_empty_directory_shows_pill() {
    let entries = [tree_entry("empty_folder", true, 0)];
    let summary = summarize_offered_tree(9, &descriptors(&entries)).expect("empty dir summary");
    assert_eq!(summary.file_count, 1);
    assert_eq!(summary.primary_file_name, "empty_folder");
    assert_eq!(summary.total_bytes, 0);
}

/// 目录与普通文件混合复制：顶层条目数同时计入文件夹与顶层文件，子树文件不重复计数但计入总字节。
#[test]
fn summary_mixed_directory_and_file_shows_pill() {
    let entries = [
        tree_entry("folder", true, 0),
        tree_entry("folder/a.txt", false, 4),
        tree_entry("readme.md", false, 6),
    ];
    let summary = summarize_offered_tree(10, &descriptors(&entries)).expect("mixed summary");
    assert_eq!(summary.file_count, 2);
    assert_eq!(summary.primary_file_name, "folder");
    assert_eq!(summary.total_bytes, 10);
}

/// 空条目列表无有效内容，不产生摘要（避免空悬提示）。
#[test]
fn summary_without_entries_is_none() {
    assert!(summarize_offered_tree(11, &[]).is_none());
}

/// 保存目录树：空目录被创建、嵌套文件按相对路径落盘，且按拉流槽位索引读取目录返回空内容不报错。
#[test]
fn save_tree_creates_empty_dirs_and_nested_files() {
    struct MemoryTreeSource {
        blobs: Vec<Vec<u8>>,
    }

    impl VirtualFileChunkSource for MemoryTreeSource {
        fn read_chunk(
            &self,
            file_index: usize,
            offset: u64,
            max_len: usize,
        ) -> Result<Vec<u8>, VirtualFileError> {
            let Some(blob) = self.blobs.get(file_index) else {
                return Err(VirtualFileError::InvalidFileIndex {
                    file_index,
                    total_files: self.blobs.len(),
                });
            };
            if offset >= blob.len() as u64 {
                return Ok(Vec::new());
            }
            let start = offset as usize;
            let end = (start + max_len).min(blob.len());
            Ok(blob[start..end].to_vec())
        }

        fn cancel(&self, _file_index: usize) {}
    }

    let entries = [
        tree_entry("bundle", true, 0),
        tree_entry("bundle/empty", true, 0),
        tree_entry("bundle/sub", true, 0),
        tree_entry("bundle/sub/asset.bin", false, 5),
    ];
    let descriptors = descriptors(&entries);
    let temp = tempfile::tempdir().expect("tempdir");
    let source = Arc::new(MemoryTreeSource {
        blobs: vec![Vec::new(), Vec::new(), Vec::new(), b"hello".to_vec()],
    });
    let report = save_offered_tree(temp.path(), &descriptors, source).expect("save tree");
    assert_eq!(report.top_level_count, 1);
    assert_eq!(report.descriptor_count, 4);
    assert_eq!(
        report.first_top_level_path,
        Some(temp.path().join("bundle"))
    );
    assert!(temp.path().join("bundle/empty").is_dir());
    assert_eq!(
        std::fs::read(temp.path().join("bundle/sub/asset.bin")).expect("read saved asset"),
        b"hello"
    );
}
