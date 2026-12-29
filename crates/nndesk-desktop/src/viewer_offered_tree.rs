//! 主控端目录树虚拟文件 offer 的会话级缓存、顶缘胶囊摘要与保存落盘辅助。
//!
//! 设计原因：目录树 offer 中文件夹条目没有普通文件拉流槽位（`files` 为 `None`、`size = 0`），
//! 旧摘要缓存只保存顶层普通文件，导致纯目录/空目录/仅含目录子树的复制没有任何顶缘提示；
//! 这里直接基于 `VirtualFileDescriptor` 目录树计算摘要并保存整棵树（含空目录），与普通文件旧链路解耦。
//!
//! @author kongweiguang

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use nndesk_infrastructure::platform::{
    mac_file_promise_drop::{write_promised_file, write_promised_file_to_path},
    virtual_file_source::{VirtualFileChunkSource, VirtualFileDescriptor},
};
use nndesk_ui::OfferedRemoteFilesSummary;

use crate::{
    session_bridge::DesktopSessionBridge,
    viewer_virtual_files::{Plane3VirtualFileChunkSource, build_virtual_descriptors},
};

/// 当前会话挂载中的目录树虚拟文件 offer 快照，保留完整描述符与窗口拉流数据源供摘要、拖出与保存复用。
#[derive(Clone)]
pub struct OfferedVirtualTreeOffer {
    /// 对端分配的 offer 标识，用于顶缘胶囊手动收起与状态去重。
    pub offer_id: u64,
    /// 与窗口拉流数据源槽位严格 1:1 对齐的完整目录树描述符（含空目录与嵌套文件）。
    pub descriptors: Vec<VirtualFileDescriptor>,
    /// 按需读取嵌套普通文件数据的分块数据源；目录索引读取返回空切片。
    pub source: Arc<dyn VirtualFileChunkSource>,
}

/// 保存目录树 offer 后的结果摘要：顶层条目数、首个顶层目标路径与描述符总数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferedTreeSaveReport {
    /// 顶层文件或文件夹条目数（用于顶缘提示与保存完成文案）。
    pub top_level_count: usize,
    /// 描述符总数（含嵌套文件与空目录）。
    pub descriptor_count: usize,
    /// 首个顶层条目的本地保存路径（用于单顶层条目提示）。
    pub first_top_level_path: Option<PathBuf>,
}

/// 从完整目录树描述符计算顶缘胶囊摘要。
///
/// 计数语义：`file_count` 统计顶层条目（含文件夹与普通文件），不把子目录内文件重复计入；
/// `total_bytes` 汇总整棵树所有普通文件字节数（文件夹恒为 0）；空目录仍返回有效摘要以便展示提示。
pub fn summarize_offered_tree(
    offer_id: u64,
    descriptors: &[VirtualFileDescriptor],
) -> Option<OfferedRemoteFilesSummary> {
    let mut top_level_count = 0_usize;
    let mut primary_file_name = None;
    let mut total_bytes = 0_u64;
    for descriptor in descriptors {
        if !descriptor.is_directory() {
            total_bytes = total_bytes.saturating_add(descriptor.size);
        }
        if relative_segments(&descriptor.name).len() == 1 {
            top_level_count += 1;
            if primary_file_name.is_none() {
                primary_file_name = Some(descriptor.name.clone());
            }
        }
    }
    if top_level_count == 0 {
        return None;
    }
    Some(OfferedRemoteFilesSummary {
        offer_id,
        file_count: top_level_count,
        primary_file_name: primary_file_name?,
        total_bytes,
    })
}

/// 将整棵目录树流式保存至 `dest_dir`：先创建全部目录（保留空目录），再写入所有嵌套普通文件。
pub fn save_offered_tree(
    dest_dir: &Path,
    descriptors: &[VirtualFileDescriptor],
    source: Arc<dyn VirtualFileChunkSource>,
) -> Result<OfferedTreeSaveReport, String> {
    let top_level_count = descriptors
        .iter()
        .filter(|descriptor| relative_segments(&descriptor.name).len() == 1)
        .count();
    if top_level_count == 0 {
        return Err("当前远端剪贴板目录树为空".to_owned());
    }

    let mut first_top_level_path = None;
    for descriptor in descriptors {
        let target = tree_target_path(dest_dir, &descriptor.name)?;
        if relative_segments(&descriptor.name).len() == 1 && first_top_level_path.is_none() {
            first_top_level_path = Some(target.clone());
        }
        if descriptor.is_directory() {
            std::fs::create_dir_all(&target)
                .map_err(|err| format!("创建保存目录「{}」失败：{err}", target.display()))?;
        }
    }

    for (idx, descriptor) in descriptors.iter().enumerate() {
        if descriptor.is_directory() {
            continue;
        }
        let target = tree_target_path(dest_dir, &descriptor.name)?;
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| format!("创建保存目录「{}」失败：{err}", parent.display()))?;
        }
        let leaf = target
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| format!("目标保存路径缺少合法文件名：{}", target.display()))?;
        let mut leaf_descriptor = descriptor.clone();
        leaf_descriptor.name = leaf.to_owned();
        write_promised_file_to_path(&target, idx, &leaf_descriptor, Arc::clone(&source), None)
            .map_err(|err| format!("保存「{}」失败：{err}", descriptor.name))?;
    }

    Ok(OfferedTreeSaveReport {
        top_level_count,
        descriptor_count: descriptors.len(),
        first_top_level_path,
    })
}

/// 按 `/` 或 `\` 拆分目录树描述符相对路径，忽略防御性空段，供顶层判断与保存路径构建使用。
fn relative_segments(relative_path: &str) -> Vec<&str> {
    relative_path
        .split(['/', '\\'])
        .filter(|segment| !segment.is_empty())
        .collect()
}

/// 将已净化的目录树相对路径安全拼接到目标根目录下，拒绝空段、`.`、`..` 与路径逃逸。
fn tree_target_path(dest_dir: &Path, relative_path: &str) -> Result<PathBuf, String> {
    let segments = relative_segments(relative_path);
    if segments.is_empty() {
        return Err(format!("远端相对路径为空：「{relative_path}」"));
    }
    let mut target = dest_dir.to_path_buf();
    for segment in segments {
        if segment == "." || segment == ".." || segment.contains('\0') {
            return Err(format!("远端相对路径包含不安全片段：「{relative_path}」"));
        }
        target.push(segment);
    }
    if !target.starts_with(dest_dir) {
        return Err(format!("远端相对路径逃逸目标目录：「{relative_path}」"));
    }
    Ok(target)
}

impl DesktopSessionBridge {
    /// 读取当前会话缓存的远端剪贴板文件/目录树轻量摘要（供会话顶缘胶囊渲染）。
    ///
    /// 目录树 offer 优先从完整描述符计算摘要，纯目录/空目录即使没有任何普通文件拉流槽位也返回 `Some`。
    pub(crate) fn offered_remote_files_summary_impl(&self) -> Option<OfferedRemoteFilesSummary> {
        {
            let tree = self
                .session
                .offered_virtual_tree
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(tree) = tree.as_ref() {
                return summarize_offered_tree(tree.offer_id, &tree.descriptors);
            }
        }
        let guard = self
            .session
            .offered_remote_files
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let (offer_id, files) = guard.as_ref()?;
        let (descriptors, _) = build_virtual_descriptors(files.clone());
        let first = descriptors.first()?;
        let total_bytes = descriptors
            .iter()
            .fold(0_u64, |acc, d| acc.saturating_add(d.size));
        Some(OfferedRemoteFilesSummary {
            offer_id: *offer_id,
            file_count: descriptors.len(),
            primary_file_name: first.name.clone(),
            total_bytes,
        })
    }

    /// 返回当前会话是否缓存有可按需拉流或拖出的远端剪贴板文件/目录树。
    pub(crate) fn has_offered_remote_files_impl(&self) -> bool {
        self.offered_remote_files_summary_impl().is_some()
    }

    /// 在独立 STA 线程非阻塞启动 Windows 原生 `DoDragDrop` 虚拟文件/目录树流式拖出（GPUI 主线程 0ms 返回）。
    pub(crate) fn begin_virtual_file_drag_out_impl(&self) -> Result<(), String> {
        {
            let mut active = self
                .session
                .active_drag_out
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(ref existing) = *active
                && !existing.is_finished()
            {
                return Ok(());
            }
            *active = None;
        }
        let (descriptors, source): (Vec<VirtualFileDescriptor>, Arc<dyn VirtualFileChunkSource>) =
            if let Some(tree) = self
                .session
                .offered_virtual_tree
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
            {
                (tree.descriptors, tree.source)
            } else {
                let offered = self
                    .session
                    .offered_remote_files
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .as_ref()
                    .map(|(_, files)| files.clone())
                    .unwrap_or_default();
                let (descriptors, valid_offers) = build_virtual_descriptors(offered);
                let source: Arc<dyn VirtualFileChunkSource> = Arc::new(
                    Plane3VirtualFileChunkSource::for_session(&self.session, valid_offers),
                );
                (descriptors, source)
            };
        if descriptors.is_empty() {
            return Err("当前无可供拖出的远端剪贴板文件".to_owned());
        }
        let owner_tid = nndesk_infrastructure::current_os_thread_id();
        let handle = nndesk_infrastructure::spawn_virtual_file_drag_out(
            descriptors,
            source,
            owner_tid,
            None,
        )
        .map_err(|err| format!("启动虚拟文件流式拖出失败：{err}"))?;
        *self
            .session
            .active_drag_out
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(handle);
        Ok(())
    }

    /// 用户显式点击「保存至下载」后（在后台线程池调用），将当前远端剪贴板文件/目录树流式落盘至本机下载目录并返回可读摘要。
    pub(crate) fn save_offered_remote_files_impl(&self) -> Result<String, String> {
        let dest_dir = dirs::download_dir()
            .or_else(dirs::desktop_dir)
            .ok_or_else(|| "无法定位本机下载或桌面目录".to_owned())?;
        if let Some(tree) = self
            .session
            .offered_virtual_tree
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            let report = save_offered_tree(&dest_dir, &tree.descriptors, tree.source)?;
            if report.top_level_count == 1
                && let Some(saved_path) = report.first_top_level_path
            {
                return Ok(format!("已流式保存至 {}", saved_path.display()));
            }
            return Ok(format!(
                "已将 {} 个远端文件保存至 {}",
                report.top_level_count,
                dest_dir.display()
            ));
        }
        let offered = self
            .session
            .offered_remote_files
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|(_, files)| files.clone())
            .unwrap_or_default();
        let (descriptors, valid_offers) = build_virtual_descriptors(offered);
        if descriptors.is_empty() {
            return Err("当前远端剪贴板文件已过期或被清空".to_owned());
        }
        let source: Arc<dyn VirtualFileChunkSource> = Arc::new(
            Plane3VirtualFileChunkSource::for_session(&self.session, valid_offers),
        );
        let mut last_saved = None;
        for (idx, desc) in descriptors.iter().enumerate() {
            let path = write_promised_file(&dest_dir, idx, desc, Arc::clone(&source))
                .map_err(|err| format!("保存「{}」失败：{err}", desc.name))?;
            last_saved = Some(path);
        }
        if descriptors.len() == 1
            && let Some(saved_path) = last_saved
        {
            Ok(format!("已流式保存至 {}", saved_path.final_path.display()))
        } else {
            Ok(format!(
                "已将 {} 个远端文件保存至 {}",
                descriptors.len(),
                dest_dir.display()
            ))
        }
    }
}

#[cfg(test)]
#[path = "../tests/units/viewer_offered_tree.rs"]
mod tests;
