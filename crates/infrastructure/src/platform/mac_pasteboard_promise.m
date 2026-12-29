/**
 * @file crates/infrastructure/src/platform/mac_pasteboard_promise.m
 * @brief macOS `NSPasteboardItemDataProvider` 延迟虚拟文件承诺与 `changeCount` 自回环防护 Objective-C (ARC) 桥接层。
 *
 * 根因设计：
 * - 针对每个顶层复制项挂载 `NSPasteboardItem`，仅按需承诺 `NSPasteboardTypeFileURL` (`public.file-url`)；
 * - 同时写入 `org.nspasteboard.TransientType` 与 `com.kongweiguang.nndesk.virtual-clipboard-origin` 空标记数据：
 *   前者阻止 Paste / Maccy / Raycast 等第三方剪贴板管理器后台预读触发全量下载，后者供本机轮询零开销识别自回环；
 *   来源标记必须是合法 reverse-DNS UTI，否则新版 AppKit 会拒绝写入并在并发挂载/日志路径触发崩溃；
 * - 主线程触发粘贴拉流时在后台队列调用 Rust 兑现回调，并短片泵送 RunLoop 保持 AppKit 响应不转彩球；
 * - 撤回或会话结束时仅当 `NSPasteboard.changeCount == expected_change_count` 才执行 `clearContents`，绝不误清用户新复制内容。
 *
 * @author kongweiguang
 */

#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef bool (*NNDeskPromiseResolveFn)(
    const void *rust_ctx,
    uint64_t offer_id,
    size_t item_index,
    char *out_utf8_path,
    size_t out_cap);

typedef void (*NNDeskPromiseReleaseCtxFn)(void *rust_ctx);

static NSPasteboardType const kNNDeskTransientType = @"org.nspasteboard.TransientType";
static NSPasteboardType const kNNDeskOriginType =
    @"com.kongweiguang.nndesk.virtual-clipboard-origin";
/// 旧版本写入的非标准来源标记，仅用于读取兼容，绝不再写入（AppKit 可能拒绝非合法 UTI）。
static NSPasteboardType const kNNDeskLegacyOriginType = @"NNDeskVirtualClipboardOrigin";
/// 旧式文件承诺类型（`NSFilesPromisePboardType` 的字符串值，避免直接引用已弃用符号触发告警）。
static NSPasteboardType const kNNDeskLegacyFilesPromiseType =
    @"Apple files promise pasteboard type";

@interface NNDeskPasteboardPromiseProvider : NSObject <NSPasteboardItemDataProvider> {
  uint64_t _offerId;
  NSArray<NSPasteboardItem *> *_items;
  void *_rustCtx;
  NNDeskPromiseResolveFn _resolveFn;
  NNDeskPromiseReleaseCtxFn _releaseCtxFn;
  NSLock *_lock;
  BOOL _withdrawn;
}

@property(nonatomic, readonly) NSArray<NSPasteboardItem *> *items;

- (instancetype)initWithOfferId:(uint64_t)offerId
                      itemCount:(size_t)itemCount
                        rustCtx:(void *)rustCtx
                      resolveFn:(NNDeskPromiseResolveFn)resolveFn
                   releaseCtxFn:(NNDeskPromiseReleaseCtxFn)releaseCtxFn;
- (void)withdraw;
@end

@implementation NNDeskPasteboardPromiseProvider

/// 在 `_lock` 下返回挂载至 `NSPasteboard` 的延迟承诺条目快照（撤回后为 `nil`）。
- (NSArray<NSPasteboardItem *> *)items {
  [_lock lock];
  NSArray<NSPasteboardItem *> *snapshot = _items;
  [_lock unlock];
  return snapshot;
}

/// 初始化指定 `offerId` 与顶层条目数量的延迟数据提供者，为每项打上 `TransientType` 与来源标记。
- (instancetype)initWithOfferId:(uint64_t)offerId
                      itemCount:(size_t)itemCount
                        rustCtx:(void *)rustCtx
                      resolveFn:(NNDeskPromiseResolveFn)resolveFn
                   releaseCtxFn:(NNDeskPromiseReleaseCtxFn)releaseCtxFn {
  self = [super init];
  if (self) {
    _offerId = offerId;
    _rustCtx = rustCtx;
    _resolveFn = resolveFn;
    _releaseCtxFn = releaseCtxFn;
    _lock = [[NSLock alloc] init];
    _withdrawn = NO;

    NSMutableArray<NSPasteboardItem *> *arr =
        [NSMutableArray arrayWithCapacity:(NSUInteger)itemCount];
    NSData *emptyMarker = [NSData data];
    for (size_t i = 0; i < itemCount; i++) {
      NSPasteboardItem *item = [[NSPasteboardItem alloc] init];
      [item setDataProvider:self forTypes:@[ NSPasteboardTypeFileURL ]];
      [item setData:emptyMarker forType:kNNDeskTransientType];
      [item setData:emptyMarker forType:kNNDeskOriginType];
      [arr addObject:item];
    }
    _items = [arr copy];
  }
  return self;
}

/// 标记当前提供者已撤回，阻止后续粘贴拉流继续兑现；同时置空 `_items`，
/// 打断 `self -> _items -> NSPasteboardItem -> dataProvider(self)` 强引用环，保证 `-dealloc` 必定执行并释放 Rust `Arc`。
- (void)withdraw {
  [_lock lock];
  _withdrawn = YES;
  _items = nil;
  [_lock unlock];
}

/// 线程安全查询当前承诺批次是否已被撤回。
- (BOOL)isWithdrawn {
  [_lock lock];
  BOOL w = _withdrawn;
  [_lock unlock];
  return w;
}

/// AppKit 在访达粘贴触发时回调兑现第 `idx` 项的 `public.file-url`，后台拉流期间短片驱动主线程 RunLoop 防卡死。
- (void)pasteboard:(nullable NSPasteboard *)pasteboard
                  item:(NSPasteboardItem *)item
    provideDataForType:(NSPasteboardType)type {
  (void)pasteboard;
  if (![type isEqualToString:NSPasteboardTypeFileURL] || _resolveFn == NULL ||
      _rustCtx == NULL) {
    return;
  }
  NSUInteger idx = NSNotFound;
  [_lock lock];
  if (!_withdrawn && _items != nil) {
    idx = [_items indexOfObjectIdenticalTo:item];
  }
  [_lock unlock];
  if (idx == NSNotFound) {
    return;
  }

  __block BOOL finished = NO;
  __block BOOL ok = NO;
  __block NSString *resolvedPath = nil;
  NSLock *doneLock = [[NSLock alloc] init];
  // 后台闭包显式强持有 provider：拉流返回前绝不进入 `-dealloc`，`_rustCtx` 背后的 Rust `Arc` 始终有效，杜绝 UAF。
  NNDeskPasteboardPromiseProvider *strongSelf = self;

  dispatch_async(
      dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        char pathBuf[4096];
        memset(pathBuf, 0, sizeof(pathBuf));
        BOOL res = strongSelf->_resolveFn(strongSelf->_rustCtx, strongSelf->_offerId,
                                          (size_t)idx, pathBuf, sizeof(pathBuf));
        NSString *str = nil;
        if (res && pathBuf[0] != '\0') {
          str = [NSString stringWithUTF8String:pathBuf];
        }
        [doneLock lock];
        ok = (str != nil);
        resolvedPath = str;
        finished = YES;
        [doneLock unlock];
      });

  while (true) {
    if ([self isWithdrawn]) {
      return;
    }
    [doneLock lock];
    BOOL isDone = finished;
    [doneLock unlock];
    if (isDone) {
      break;
    }
    if ([NSThread isMainThread]) {
      if (![[NSRunLoop currentRunLoop]
              runMode:NSDefaultRunLoopMode
           beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.02]]) {
        [NSThread sleepForTimeInterval:0.015];
      }
    } else {
      [NSThread sleepForTimeInterval:0.015];
    }
  }

  if (ok && resolvedPath != nil && ![self isWithdrawn]) {
    NSURL *fileUrl = [NSURL fileURLWithPath:resolvedPath];
    if (fileUrl != nil && fileUrl.absoluteString != nil) {
      [item setString:fileUrl.absoluteString forType:NSPasteboardTypeFileURL];
    }
  }
}

/// `NSPasteboard` 通知数据提供生命周期结束时的可选回调。
- (void)pasteboardFinishedWithDataProvider:(NSPasteboard *)pasteboard {
  (void)pasteboard;
}

/// ARC 销毁提供者时唯一回调 Rust 侧释放 `Arc<PasteboardPromiseStageCache>` 上下文。
- (void)dealloc {
  if (_releaseCtxFn != NULL && _rustCtx != NULL) {
    void *ctx = _rustCtx;
    _rustCtx = NULL;
    _releaseCtxFn(ctx);
  }
}

@end

/// 在主线程执行同步闭包（已在主线程或无 AppKit 主循环的无头守护/测试进程中直接执行，避免 `dispatch_sync` 死锁）。
static void nndesk_mac_pb_run_on_main(dispatch_block_t block) {
  if ([NSThread isMainThread] || NSApp == nil) {
    @autoreleasepool {
      block();
    }
  } else {
    dispatch_sync(dispatch_get_main_queue(), ^{
      @autoreleasepool {
        block();
      }
    });
  }
}

/// 挂载一批延迟虚拟文件承诺至 `NSPasteboard.generalPasteboard`，返回持有引用的 provider 指针与新 `changeCount`。
void *nndesk_mac_pb_promise_mount(
    uint64_t offer_id,
    size_t top_item_count,
    void *rust_ctx,
    NNDeskPromiseResolveFn resolve_fn,
    NNDeskPromiseReleaseCtxFn release_ctx_fn,
    int64_t *out_change_count) {
  if (top_item_count == 0 || rust_ctx == NULL || resolve_fn == NULL) {
    if (release_ctx_fn != NULL && rust_ctx != NULL) {
      release_ctx_fn(rust_ctx);
    }
    return NULL;
  }

  __block void *retainedHandle = NULL;
  __block int64_t newChangeCount = -1;
  nndesk_mac_pb_run_on_main(^{
    NNDeskPasteboardPromiseProvider *provider =
        [[NNDeskPasteboardPromiseProvider alloc] initWithOfferId:offer_id
                                                       itemCount:top_item_count
                                                         rustCtx:rust_ctx
                                                       resolveFn:resolve_fn
                                                    releaseCtxFn:release_ctx_fn];
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    [pb clearContents];
    BOOL ok = [pb writeObjects:provider.items];
    if (ok) {
      newChangeCount = (int64_t)[pb changeCount];
      retainedHandle = (__bridge_retained void *)provider;
    } else {
      // 挂载失败同样打断强引用环，确保离开作用域即 `-dealloc` 释放 Rust 上下文；
      // 同时回传 `clearContents` 后的新 `changeCount`，让 Rust 登记自有序号，避免失败清空被误判为用户清空剪贴板。
      newChangeCount = (int64_t)[pb changeCount];
      [provider withdraw];
    }
  });

  if (out_change_count != NULL) {
    *out_change_count = newChangeCount;
  }
  return retainedHandle;
}

/// 撤回并释放先前挂载的 `NNDeskPasteboardPromiseProvider`；仅当粘贴板仍处于 `expected_change_count` 时清空并返回新 `changeCount`。
int64_t nndesk_mac_pb_promise_withdraw(
    void *provider_handle,
    int64_t expected_change_count) {
  if (provider_handle == NULL) {
    return -1;
  }
  __block int64_t afterClearCount = -1;
  nndesk_mac_pb_run_on_main(^{
    NNDeskPasteboardPromiseProvider *provider =
        (__bridge_transfer NNDeskPasteboardPromiseProvider *)provider_handle;
    [provider withdraw];
    if (expected_change_count >= 0) {
      NSPasteboard *pb = [NSPasteboard generalPasteboard];
      if ((int64_t)[pb changeCount] == expected_change_count) {
        [pb clearContents];
        afterClearCount = (int64_t)[pb changeCount];
      }
    }
  });
  return afterClearCount;
}

/// 只读查询当前系统粘贴板是否带本应用自有来源标记（新合法 UTI 或旧版兼容标记）。
///
/// 约束：只读取 `changeCount` 与类型列表元数据；严禁调用 `dataForType:` / `stringForType:` /
/// `readObjectsForClasses:`，也不得 `dispatch_sync` 主线程（轮询线程调用时主线程可能停在
/// `provideDataForType:` 的 RunLoop 泵送循环中）。
int nndesk_mac_pb_has_origin_marker(void) {
  @autoreleasepool {
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    if (pb == nil) {
      return 0;
    }
    (void)[pb changeCount];
    NSPasteboardType marker = [pb availableTypeFromArray:@[
      kNNDeskOriginType,
      kNNDeskLegacyOriginType,
    ]];
    return marker != nil ? 1 : 0;
  }
}

/// 逐项读取 `NSPasteboard.generalPasteboard` 中已落地的 `public.file-url` 路径，以 malloc 数组返回。
///
/// 设计约束：
/// - 直接运行在调用方剪贴板专用工作线程，不 hop 主线程，避免与 `provideDataForType:` 主线程泵送互锁；
/// - 先按条目 `types` 过滤自有来源/瞬态/隐私标记，绝不在自有 promise 上触发 `stringForType:public.file-url`；
/// - 只读取 `public.file-url` 字符串，不调用 `readObjectsForClasses:options:` 触发第三方文件承诺；
/// - 仅提供 `NSFilesPromisePboardType` 而没有真实 URL 的条目跳过并计入 `out_skipped`，不使整批失败；
/// - 解析 Finder 别名到目标 URL，跳过符号链接、未下载 iCloud 占位文件及缺失/不可读路径；
/// - 返回 0 表示读取成功（含空列表），非 0 表示基础读取失败，由 Rust 侧返回错误且不推进游标。
int32_t nndesk_mac_pb_read_file_urls(
    size_t max_count,
    char ***out_paths,
    size_t *out_count,
    size_t *out_skipped,
    bool *out_truncated) {
  if (out_paths == NULL || out_count == NULL || out_skipped == NULL ||
      out_truncated == NULL) {
    return -1;
  }
  *out_paths = NULL;
  *out_count = 0;
  *out_skipped = 0;
  *out_truncated = false;
  if (max_count == 0) {
    return 0;
  }

  char **paths = NULL;
  size_t count = 0;
  size_t skipped = 0;
  bool truncated = false;
  int32_t status = 0;
  @autoreleasepool {
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    if (pb == nil) {
      status = -2;
    } else {
      NSArray<NSPasteboardItem *> *items = [pb pasteboardItems];
      if (items != nil && items.count > 0) {
        paths = calloc(max_count, sizeof(char *));
        if (paths == NULL) {
          status = -3;
        } else {
          NSArray<NSPasteboardType> *blockedTypes = @[
            kNNDeskOriginType,
            kNNDeskLegacyOriginType,
            kNNDeskTransientType,
            @"org.nspasteboard.ConcealedType",
            @"org.nspasteboard.AutoGeneratedType",
          ];
          for (NSPasteboardItem *item in items) {
            NSArray<NSPasteboardType> *types = item.types;
            if (types == nil || types.count == 0) {
              skipped += 1;
              continue;
            }
            if ([types firstObjectCommonWithArray:blockedTypes] != nil) {
              skipped += 1;
              continue;
            }
            NSString *urlString = [item stringForType:NSPasteboardTypeFileURL];
            NSURL *url =
                (urlString != nil && urlString.length > 0)
                    ? [NSURL URLWithString:urlString]
                    : nil;
            if (url == nil || !url.isFileURL) {
              // 仅提供 NSFilesPromisePboardType 等未物化条目取不到真实 URL 时跳过当前项，不整批失败。
              skipped += 1;
              continue;
            }
            // Finder 别名解析为真实目标；普通文件/目录按文档原样返回，无法解析则跳过当前项。
            NSError *resolveError = nil;
            NSURL *resolvedURL =
                [NSURL URLByResolvingAliasFileAtURL:url
                                            options:NSURLBookmarkResolutionWithoutUI
                                              error:&resolveError];
            if (resolvedURL == nil) {
              skipped += 1;
              continue;
            }
            url = resolvedURL;
            id resourceType = nil;
            NSError *resourceError = nil;
            if (![url getResourceValue:&resourceType
                                forKey:NSURLFileResourceTypeKey
                                 error:&resourceError] ||
                resourceType == nil ||
                [resourceType isEqualToString:NSURLFileResourceTypeSymbolicLink]) {
              skipped += 1;
              continue;
            }
            id isUbiquitous = nil;
            if ([url getResourceValue:&isUbiquitous
                                forKey:NSURLIsUbiquitousItemKey
                                 error:NULL] &&
                [isUbiquitous boolValue]) {
              id downloadStatus = nil;
              if ([url getResourceValue:&downloadStatus
                                  forKey:NSURLUbiquitousItemDownloadingStatusKey
                                   error:NULL] &&
                  downloadStatus != nil &&
                  ![downloadStatus
                      isEqualToString:NSURLUbiquitousItemDownloadingStatusCurrent]) {
                skipped += 1;
                continue;
              }
            }
            NSString *path = url.path;
            if (path == nil || path.length == 0) {
              skipped += 1;
              continue;
            }
            const char *utf8 = [path UTF8String];
            if (utf8 == NULL) {
              skipped += 1;
              continue;
            }
            if (count >= max_count) {
              truncated = true;
              break;
            }
            char *dup = strdup(utf8);
            if (dup == NULL) {
              status = -4;
              break;
            }
            paths[count++] = dup;
          }
        }
      }
    }
  }

  if (status != 0) {
    if (paths != NULL) {
      for (size_t i = 0; i < count; i++) {
        free(paths[i]);
      }
      free(paths);
    }
    *out_skipped = skipped;
    *out_truncated = truncated;
    return status;
  }
  *out_paths = paths;
  *out_count = count;
  *out_skipped = skipped;
  *out_truncated = truncated;
  return 0;
}

/// 释放 `nndesk_mac_pb_read_file_urls` 返回的 malloc 路径数组，避免泄漏每条路径字符串。
void nndesk_mac_pb_free_file_urls(char **paths, size_t count) {
  if (paths == NULL) {
    return;
  }
  for (size_t i = 0; i < count; i++) {
    free(paths[i]);
  }
  free(paths);
}

/// 测试辅助：向 `NSPasteboard.generalPasteboard` 写入给定文件 URL（可选附带未物化 legacy promise 条目与自有来源标记）。
/// 仅供集成测试验证 macOS 读取路径，生产逻辑不调用。
int32_t nndesk_mac_pb_test_set_file_urls(
    size_t count,
    const char *const *paths,
    bool include_promise_item,
    bool with_origin_marker) {
  if (count > 0 && paths == NULL) {
    return -1;
  }
  @autoreleasepool {
    NSMutableArray<NSPasteboardItem *> *items = [NSMutableArray array];
    NSData *emptyMarker = [NSData data];
    for (size_t i = 0; i < count; i++) {
      if (paths[i] == NULL) {
        return -1;
      }
      NSString *path = [NSString stringWithUTF8String:paths[i]];
      if (path == nil) {
        return -1;
      }
      NSURL *url = [NSURL fileURLWithPath:path];
      NSPasteboardItem *item = [[NSPasteboardItem alloc] init];
      [item setString:url.absoluteString forType:NSPasteboardTypeFileURL];
      if (with_origin_marker) {
        [item setData:emptyMarker forType:kNNDeskOriginType];
      }
      [items addObject:item];
    }
    if (include_promise_item) {
      NSPasteboardItem *promiseItem = [[NSPasteboardItem alloc] init];
      [promiseItem setData:emptyMarker forType:kNNDeskLegacyFilesPromiseType];
      [items addObject:promiseItem];
    }
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    [pb clearContents];
    if (items.count == 0) {
      return 0;
    }
    return [pb writeObjects:items] ? 0 : -1;
  }
}

/// 读取宿主机 `NSPasteboard.generalPasteboard` 中的本地文件列表（以 `\n` 分隔的 UTF-8 路径）；
/// 若命中 `skip_own_change_count`、自有来源标记或 `TransientType` 则返回 `0`（绝不提前触发数据提供者）。
size_t nndesk_mac_pb_read_local_file_paths(
    int64_t skip_own_change_count,
    char *out_buf,
    size_t out_cap) {
  if (out_buf == NULL || out_cap == 0) {
    return 0;
  }
  __block size_t written = 0;
  nndesk_mac_pb_run_on_main(^{
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    int64_t cc = (int64_t)[pb changeCount];
    if (skip_own_change_count >= 0 && cc == skip_own_change_count) {
      return;
    }
    NSPasteboardType marker = [pb availableTypeFromArray:@[
      kNNDeskOriginType,
      kNNDeskTransientType,
      @"org.nspasteboard.ConcealedType",
      @"org.nspasteboard.AutoGeneratedType"
    ]];
    if (marker != nil) {
      return;
    }
    NSDictionary *opts = @{NSPasteboardURLReadingFileURLsOnlyKey : @YES};
    NSArray<NSURL *> *urls =
        [pb readObjectsForClasses:@[ [NSURL class] ] options:opts];
    if (urls == nil || urls.count == 0) {
      return;
    }
    NSMutableString *joined = [NSMutableString string];
    for (NSURL *u in urls) {
      NSString *p = u.path;
      if (p != nil && p.length > 0) {
        if (joined.length > 0) {
          [joined appendString:@"\n"];
        }
        [joined appendString:p];
      }
    }
    const char *utf8 = [joined UTF8String];
    if (utf8 != NULL) {
      size_t len = strlen(utf8);
      if (len + 1 <= out_cap) {
        memcpy(out_buf, utf8, len + 1);
        written = len;
      }
    }
  });
  return written;
}
