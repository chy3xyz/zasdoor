# Zasdoor 二次开发最佳实践

本文面向在 zasdoor 全栈管理框架上扩展业务模块的开发者。它记录本仓库
沉淀下来的架构约定、zent/zmodu 用法、安全与性能规范,以及踩过的坑。

配套阅读:`docs/streaming.md`(AI 流式契约)、`docs/backup.md`(备份剧本)、
zent 仓库 `docs/BEST_PRACTICES.md`(ORM 层通用规范)。

---

## 1. 架构总览

```
HTTP 请求
  │
  ▼
api.zig(HTTP 路由/鉴权/参数绑定/DTO)   ← zmodu.http
  │
  ▼
service.zig(领域逻辑/校验/编排)          ← 无 HTTP、无 SQL
  │
  ▼
persistence.zig(*Store: 全部 SQL)        ← zent builder / crud_helpers
  │
  ▼
zent codegen Client ──► sqlite / PostgreSQL
```

- 分层职责严格:**api 层做 HTTP 翻译,service 层做业务,persistence 层做数据**。
  新模块请保持同样的六文件骨架(见 §2),不要跨层写 SQL 或 HTTP。
- 后端每个模块是一个目录:`src/modules/<name>/`;前端对应
  `web/src/pages/<Name>.tsx` + `web/src/api/<domain>/`。
- 依赖关系:`api → service → persistence → zent`;模块间只通过
  service 的指针(见 §3 服务装配)协作,不直接共享 store。

---

## 2. 新增一个业务模块(分步)

### 2.1 骨架(与 user/task 模块同构)

```
src/modules/order/
  model.zig        zent schema-as-code:表/字段/索引/唯一约束
  persistence.zig  OrderStore + DTO(OrderRow / OrderListResult)+ 本模块 infos
  service.zig      领域服务(校验、编排),无 HTTP/SQL
  api.zig          pub fn OrderApi(comptime Service: type) type + registerRoutes
  module.zig       zmodu.api.Module 元数据(生命周期钩子为 no-op)
  root.zig         barrel:pub const model/persistence/service/api/module
```

要点:

- `model.zig` 用 `zent.core.schema.Schema` 与 `zent.core.field.*` 定义表:

  ```zig
  const zent = @import("zent");
  const field = zent.core.field;
  const Schema = zent.core.schema.Schema;

  pub const Order = Schema("Order", .{
      .fields = &.{
          field.String("code"),
          field.Int("amount").Default(0),
          field.Int("tenant_id").Default(0),   // 多租户模块必须带
          field.String("status").Default("pending"),
      },
      .mixins = &.{zent.core.mixin.TimeMixin},  // created_at/updated_at 自动维护
      .indexes = &.{zent.core.index.Fields(&.{ "status", "created_at" })},
  });
  ```

  规则:时间字段一律用 `TimeMixin`,不手写;热查询路径建索引;
  唯一业务键(邮箱/模板 code/provider name)用 schema 唯一约束并在
  service 层处理 `error.UniqueViolation`(见 §5.3)。

- `persistence.zig` 头部按惯例导出:

  ```zig
  const schema = @import("../../schema.zig");
  pub const infos = zent.codegen.graph.buildGraph(&.{model.Order}).types;
  pub const Client = schema.Client;
  pub const OrderInfo = infos[0];
  ```

### 2.2 注册进 schema.zig

在 `src/schema.zig` 把新表加入**唯一**的全量 graph:

```zig
const graph = zent.codegen.graph.buildGraph(&.{ tenant_model.Tenant, user_model.User, /* ... */ order_model.Order });
pub const infos = graph.types;
```

> zent 自 v0.29.4 起把 `buildGraph` 的 comptime 分支配额提到 1M(实测单次可
> 容纳约 400 张表,见 zent `docs/UPGRADING.md` §7a),早期「表多要拆 graph」
> 的说法已过时;拆图还会挡住跨表 `WithEdge`。全项目保持一个 graph、
> `infos = graph.types`。

### 2.3 服务装配(main.zig 手工 DI)

在 `src/main.zig` 依次:初始化 Store → Service → 传入 Api 泛型:

```zig
var order_store = order.persistence.OrderStore.init(allocator, store_env.client);
var order_svc = order.service.OrderService.init(allocator, &order_store, ...);
// ...
var v1 = server.group("/api/v1");
try order.api.OrderApi(@TypeOf(order_svc)).init(&order_svc, ...).registerRoutes(&v1);
```

模块间依赖用显式指针注入(参考 `ai.service.SkillsRefs`,
main.zig:158-168);不要在模块内直接 `@import` 其他模块的 store 单例。

### 2.4 前端页面

1. `web/src/pages/Order.tsx` 写页面(SolidJS);
2. `web/src/api/order/{path,query,types,index}.ts` 封装后端 API
   (`path.ts` 集中 URL,基于 `APP_CONFIG.apiPrefix`;axios 实例在
   `api/client.ts`,自动带 Bearer、401 全局登出);
3. `web/src/index.tsx` 用 `lazy(() => import(...))` + `<Route>` 注册,
   `constants/routePath.ts` 加路径常量,`MainLayout` 侧边栏加菜单;
4. 管理页面包 `<AdminGate>`,登录页包 `<Protected>`。

### 2.5 注册模块元数据

`module.zig` 导出 `zmodu.api.Module` 元数据并在 `main.zig` 传入
`Application.init`;HTTP 路由不进模块生命周期,由 main.zig 手工挂载
(这是本项目的既定模式)。

---

## 3. zent 使用规范(本仓库沉淀)

### 3.1 首选 crud_helpers(尽量别手搓 Query 生命周期)

| 需求 | 用 | 示例 |
|---|---|---|
| 按主键查单行 | `crud.get(accessor, id)` | `crud.get(client.order, id)` |
| 按谓词查单行 | `crud.first(accessor, preds)` | `crud.first(client.order, .{preds.codeEQ(...)})` |
| 最新一条 | `crud.latest(accessor, preds, "created_at")` | 取最近登录/最近 token |
| 存在性 | `crud.exists(accessor, preds)` | upsert 前判断 |
| 计数 | `crud.count(accessor, preds)` | 仪表盘统计 |
| 列表 | `crud.all(accessor, preds)` | 全量小表 |
| 结构体插入 | `crud.create(accessor, .{ .f = v, ... })` | `crud.create(client.order, .{ .code = c, .status = 0 })` |
| 固定字段更新 | `crud.update(accessor, .{ .f = v }, preds)` | 返回匹配行数(内置 MySQL matched-rows 回查);`!bool` 判 `> 0` |
| 按条件删除 | `crud.delete(accessor, preds)` | 替代 `Delete`+`Where`+`Exec` 样板;事务内用 `tx.client.x` |
| 分页+排序 | `crud.paginatedWithOptions(accessor, preds, opts, page, size)` | 见 §3.2 |
| 纯原子增减 | `crud.increment(accessor, "col", delta, preds)` | 不附带其它列时;需显式写同一 `now` 的 `updated_at` 时保留 `setExprArgs` |
| 事务 | `beginTx`(见 §3.4) | 多步写 |

统一在 `persistence.zig` 顶部 `const crud = zent.crud_helpers;`。**避免手搓样板**:
不要为单表固定字段写操作展开一长串 `_ = try b.setFieldValue(...)` / `_ = try d.Exec()`
(全仓持久化层已按此收敛);也不要连续多次 `_ = try q.Where(...)` 拼同一个条件集。
必须用 builder 的场景(如条件可选补丁、列投影、`paged`/`SumOrZero`/`BulkInsert`):
无条件多字段用 `try u.setFields(.{...})`(`!void`,不要 `_ = try`),**可选 `?T` 条件字段
(`null` 表示不改)必须留在 `if (x) |v| _ = try u.setFieldValue(...)` 里**,不能塞进
`setFields`/`crud.update` 的结构体(`null` 会写 SQL NULL)。同一 `Query` 的固定多谓词合并
成一次 `q.Where(.{ p1, p2 })` 或动态 `preds_buf` slice;动态选项可用 `q.apply(QueryOptions{...})`。

### 3.2 分页与可选谓词

- 固定谓词:`crud.paginatedWithOptions(client.x, .{preds.aEQ(...)}, .{ .sort_col = "created_at", .desc = true }, page, page_size)`,
  返回 `PageResult`(含 `total/page/page_size/total_pages`),用
  `result.deinit(infos, XInfo, allocator)` 释放 items。
- **可选谓词**:用动态 slice 构建(zent `Where` 支持 `[]sql.Predicate`):

  ```zig
  var preds_buf: [3]zent.sql.Predicate = undefined;
  var n_preds: usize = 0;
  if (status) |s| { preds_buf[n_preds] = preds.statusEQ(.{ .string = s }); n_preds += 1; }
  var result = try crud.paginatedWithOptions(client.x, preds_buf[0..n_preds], .{ .sort_col = "created_at", .desc = true }, page, page_size);
  ```

- **排序列永远白名单校验**(防排序注入):

  ```zig
  const sort_col_name: []const u8 = if (sort_col) |col| blk: {
      if (!std.mem.eql(u8, col, "name") and !std.mem.eql(u8, col, "created_at")) break :blk "created_at";
      break :blk col;
  } else "created_at";
  ```

  `paginatedWithOptions` 内部对非法列返回 `error.InvalidSortColumn`,所以
  白名单可以只做「回退列」,双保险。

### 3.3 内存契约(最容易出 bug 的地方)

- zent 结果全部是 **owned**:`first/get/latest` 返回的实体、`All/paginated`
  的 items 都要释放;字符串字段来自 store 的 allocator。
- 释放方式(推荐简写):由 `self.client.x`(`crud.get`/`crud.first`/`crud.create`/
  `q.First()`/`q.All()`/`crud.all` 同源)产出的实体用 `defer self.client.x.deinitRow(&entity);`,
  `All()` 列表用 `var rows = ...; defer self.client.x.deinitRows(&rows);`(内部就是
  用 client allocator 调 `deinitEntity`/`deinitEntityList` 并释放 list,不用手抄 `infos, XInfo`)。
  需要显式指定 allocator 时仍可用 `zent.codegen.deinitEntity(infos, XInfo, &entity, store.allocator)`;
  `PageResult` 用 `result.deinit(infos, XInfo, allocator)`;`paged()` 用 `result.deinit()`。
  **注意**:`deinitRow`/`deinitRowWith` 要配对——`client.x.deinitRow` 只用于该 client(或其同
  allocator 的 `tx.client`)产出的行;外部 allocator `dup` 出来的行用 `deinitRowWith(allocator, &e)`。
- 本项目约定:persistence 层 `dupXxx(entity) → Row`(Row 自带
  `free(allocator)`),api 层只操作 Row;**Row 的 free 必须用 store 的
  allocator**,绝不能用 per-request arena(`ctx.allocator`)释放 gpa 分配
  ——Zig 0.17 的 arena free 是 no-op,会导致泄漏(本项目曾踩过,
  见 src/middleware/auth.zig 修复记录)。
- 需要取地址释放(`&entity`)的 `crud.first`/`crud.get` 结果必须 `var` 声明
  (`if (existing) |*e|` 指针捕获后则传 `e` 给 `deinitRow(e)`),`const` 会被编译期拒绝。

### 3.4 多步写必须开事务

两条以上写操作(含跨表)包进同一事务,失败整体回滚:

```zig
var tx = try zent.codegen.beginTx(schema.infos, self.client);
defer tx.deinit();           // 未 commit 时自动 ROLLBACK
{
    var d = tx.client.child.Delete(); ... // 事务内用 tx.client,不是 self.client
}
try tx.commit();
```

注意:`beginTx` 的 infos 必须与 client 匹配——本项目用全量
`schema.infos`(不是模块子图 infos)。事务回调方案 `crud.withTx`
对局部 struct 回调类型有兼容限制,本项目统一用手动 `beginTx/commit`。

### 3.5 查询聚合与类型

- `Sum` 返回 `f64`(zent v0.29.4 起),转整型用 `@intFromFloat(...)`,
  不要 `@intCast`。**可能为空的聚合用 `SumOrZero`**:空结果集时 `Sum` 对
  SQL NULL 抛 `error.TypeMismatch`,`SumOrZero` 会 COALESCE 回 0
  (参考 `ai.quotaForUser`)。
- `Count` 返回 `i64`;单表查询优先 `q.paged()`(窗口 `COUNT(*) OVER()` 单条
  SQL 同时拿行和总数),`crud.paginatedWithOptions` 是分两次 `Count()` +
  `All()`(2 次网络往返,见 §3.6)。
- 大表深分页:OFFSET 分页是 O(n),增长表切 `crud.cursorPage`(keyset)。

### 3.6 `setFields`、运行时 `apply` 与单往返分页(zent v1.2)

- **多字段写入用 `setFields(.{...})`**:`Create`/`Update` builder 的
  `try b.setFields(.{ .name = n, .status = s });` 内部逐字段调 `setFieldValue`,
  编译期校验字段名与值类型。它**只适合无条件全写的字段**——可选类型字段传
  `null` 会写入 SQL `NULL`!部分补丁(如 `PolicyPatch`)必须保留
  `if (patch.x) |v| _ = try u.setFieldValue("x", v);`,不要塞进 `setFields`。
  字符串值在 `Save()` 之前一直被借用(borrowed),不要提前释放或复用缓冲区。
- **运行时查询选项用 `q.apply(opts)`**(`!void`,zent ≥1.2.1 推荐配合规范选项包
  `zent.codegen.QueryOptions`):适合可选谓词/排序/分页参数动态组装的场景,`QueryOptions`
  字段类型固定(`where: ?[]const sql.Predicate`、`order_by: ?[]const sql.Order`、
  `limit: ?usize`、`offset`、`with_trashed`、`timeout_ms`、`stats` 等),比匿名 struct
  字面量多一层类型/补全提示且拼错字段名编译报错。注意 `Select` **不在** `apply` 里,
  列投影仍单独 `_ = q.Select(&.{"col"});`;builder 一律 `var q = ...; defer q.deinit();`:

  ```zig
  var q = self.client.authz_decision.Query();
  defer q.deinit();
  try q.apply(zent.codegen.QueryOptions{
      .where = preds_buf[0..n_preds], // []sql.Predicate 隐式转 ?[]const sql.Predicate
      .order_by = &[_]zent.sql.Order{zent.sql.OrderDesc("id")},
      .limit = limit,
  });
  var rows = try q.All();
  ```

- **裸 SQL 红线(上游 zent v1.2.1 `docs/AI_SQL_CONTRACT.md` / `SQL_COOKBOOK.md`)**:
  - 单表 CRUD/分页优先 typed builder / `crud_helpers`;确需 `driver.query/exec` 裸 SQL 时,
    它**不走** builder 的租户/隐私拦截器——租户表必须套 `zent.scope.forClient` +
    `withClause`/`writeClause`(注意 `.arg_index` 或 `.marker = .question` 对齐已有参数),
    或对确有必要的目录/诊断 SQL 标注 `// zent-scope: pass-through <原因>`。
  - 跨方言占位符统一写 `?` 模板:已构造 `[]const Value` 用 `zent.sql_statement.render(dialect, alloc, tmpl, args)`;
    裸 Zig 值/可空值元组(`?T` 的 `null` 自动转 SQL NULL)用 **`zent.sql_statement.renderArgs`**(见
    `services/rate_limit_db.zig`),自动把 PG 转 `$N`、拒绝混用 `$n` 与 `?`、核对占位符数与
    参数个数;返回 `Rendered` 用 `defer r.deinit(allocator)` 释放(`renderArgs` 的 `args` 切片也会一并释放,
    字符串仍是借用)。不要手工维护 `if (dialect == .postgres) translate...` 分支,也不要手工
    `render` 拼接 `withClause` 而忘了给 `forClient` 传 `.arg_index = head_args.len + 1` 导致 PG `$1` 撞号
    (需要 scope 拼接时用 `zent.scope.renderScoped`)。SET 原子自增用
    `Update().setExprArgs("col", "col + ?", args)`(内部 `b.arg` 按方言编号)。
  - 遍历结果集:每个 `while (rows.next())` 或取单行后都要检查 `if (rows.nextError()) |e| return e;`
    (`next() == null` 可能是出错中断,先查 `nextError` 再按未命中处理);`Row.getText` 是借用视图,
    留存须 `row.textDup`/`alloc.dupe`。
  - 结果释放四选一不混用:`All`/`First` → `deinitRows`/`deinitEntity`;`AllOwned` → `OwnedRows.deinit()`;
    `paged()` → `PagedResult.deinit()`(不要再对内部 list 调 `deinitRows`);`*In(arena)` → 只 `arena.deinit()`。
  - 提交前可跑 zent 源码树里的静态门禁脚本 `bash <zent仓库>/scripts/check-ai-sql.sh <本仓库 src 路径>` 扫未 scope 裸 SQL 与方言混用。

- **`q.paged(page, page_size)` vs `crud.paginatedWithOptions`**:
  `paginatedWithOptions` 内部执行独立的 `Count()` + `All()` = **2 次数据库往返**,
  且只支持单列 `ORDER BY`。单表、无 join/group/distinct 的分页优先用
  `try q.paged(page, if (page_size == 0) 10 else page_size)`(与 `paginatedWithOptions`
  的 `page_size=0→10` 默认值保持一致):只要 **1 次往返**(窗口 `COUNT(*) OVER()`,
  不符合窗口条件的形状回退 2 次查询),返回 `PagedResult`:行在 `result.items.items`、
  总数在 `result.total`,释放只调 `var res = ...; defer res.deinit();`(**不要**再对
  每行手动 `deinitEntity`)。调用方排序列仍须先过白名单再拼进 `OrderBy`。
- **分页必须有唯一 tiebreaker(zent v1.3.0 明确规范)**:`paged()` **不会**自动加
  `ORDER BY`,分页查询必须有显式 `ORDER BY` 且**最后一个排序键是 `id` 等唯一列**
  (`OrderBy(&.{ OrderDesc("created_at"), OrderDesc("id") })`)。`created_at`/`updated_at`
  是秒级时间戳、业务列(如 `name`)也可重复,只靠它们排序跨页会重复或漏行。动态键
  白名单回退与方向校验后再追加以 `id` 收尾的排序键。
- **单行写用 `SaveOne()`/`ExecOne()`(zent v1.3.0)**:期望按 PK/条件恰好命中一行且方法
  返回 `!void` 时,用 `try u.SaveOne()` / `try d.ExecOne()`(0 行 `error.NotFound`、>1 行
  `error.NotSingular`、行数未知 `error.RowsAffectedUnknown`;内部同样处理 MySQL
  matched-rows 回查),不要用 `_ = try u.Save()` 让 0 行静默成功。批量更新和靠影响行数做
  CAS 冲突判断(`bool` 返回)的方法继续用 `crud.update`/`crud.delete` 判返回值。

---

## 4. 多租户与安全规范

- **tenant_id 贯穿数据层**:所有租户数据表带 `tenant_id` 列;查询/写入
  谓词强制带 `tenant_idEQ`。公开注册固定进入默认租户(租户指定仅走认证的
  管理端 `/users` 接口)——不要信任客户端 `X-Tenant-ID` 头。
- **JWT 凭证版本**:改密/踢下线通过 `bumpTokenVersion` 原子递增
  `token_version`;新增「逐请求校验 ver」的接口沿用
  `tokenVersionGuard` + `getTokenVersion` 列投影,不要拉全行。
- **敏感列投影**:只需个别列(密码哈希、token_version)时用
  `q.Select(&.{"col"})`,不要 `getById` 拉全行。
- **`.Sensitive()` 不会阻止 JSON 泄漏(zent v1.3.0 强调)**:它只脱敏查询日志参数与
  实体 `format`;把 entity 直接交给 `std.json` / `ctx.json` / `ctx.jsonStruct` 仍会把
  密码哈希、`token_hash` 等原样输出。对外一律返回剔除敏感列的 DTO(本仓库 `*Dto`/`toDto`
  约定),或确需序列化实体时用 `try client.<entity>.toMaskedJson(allocator, &e)`。
  加密密钥/随机 nonce 等熵源直接用 `std.Io.randomSecure(io, buf)`,禁止时间戳/指针种子喂 PRNG。
- **乐观锁**:条件更新(如任务 claim)必须检查影响行数:

  ```zig
  const affected = try upd.Save();
  if (affected == 0) { /* 被别人抢先,放弃/重试 */ }
  ```

- **错误分类**:zent 把唯一/非空/外键冲突映射为
  `error.UniqueViolation` 等;service 层捕获后转业务错误,避免「先查后插」
  的竞态与多余查询。
- **日志/审计**:管理操作(登录、注册、审批、导出)写平台审计
  `audit.log(...)`;敏感操作失败不要 `catch {}` 静默吞掉——至少
  `std.log.err` 或传播错误。
- **JSON 入参**:写接口统一用 `ctx.bindJsonLoose`(snake_case/camelCase 与
  `null` 容错,缺省字段回落声明默认值);必填校验仍在 service 层,不能只
  依赖绑定。
- **文件上传**:一律走 zmodu `UploadGuard.check`——**按字节嗅探**而非
  只看扩展名(HTML/SVG 改名 `.txt` 也拒),扩展名白名单与大小上限同一次
  调用完成;失败映射 4xx(见 `file/service.zig`);入库名先过
  `sanitizeFilename`,存储键扩展名只允许字母数字。
- **出站 URL(SSRF)**:服务端主动外呼的地址(目前是 AI provider endpoint)
  写入口与出站前都过 `http/url_guard.zig`:只允许 http(s),字面回环/内网
  一律拒(防 `http://x@127.0.0.1/` 之类绕过);DNS 解析层的防护需 egress
  策略兜底。
- **分配器归属**:store 产出的行用 `store.allocator` 释放,security module
  产出的 token/口令哈希用其自身 allocator;混用请求侧 arena 的 `free` 是
  静默空操作(泄漏)。统一走 `UserService.freeSession` 一类封装;
  `scripts/run_e2e.sh` 的关机门禁会抓这类泄漏。

---

## 5. 性能注意事项

1. **索引**:凡有按某列过滤/排序的热路径,在 schema 加
   `index.Fields(&.{...})`(复合索引注意列顺序,等值在前、范围在后)。
2. **批量操作**:循环内逐条 `Update/Exec` 改 `WHERE id IN (...)` 一次
   (已落地:task `requeueStale` 用 `zent.sql.In` 对重排与失败两组各发一条
   UPDATE,整体 ≤3 次 SQL)。注意 **`crud.batchCreate` 只是便利封装,内部循环
   逐条 `create()`,仍是 N 次往返**;真正单条多值 `INSERT` 要用 `BulkInsert`:
   `var b = try client.x.BulkInsert(); defer b.deinit();` 首行直接
   `try b.setFields(.{...})`,后续每行 `b.Next()` 后再 `setFields`,最后
   `try b.SaveExec()`(借用字符串必须活到 `SaveExec()` 完成)。
3. **N+1**:列表 + 每行查关联,改 zent `WithEdge`(同 graph 内)或一次
   `IN (...)` 批量查询(如 authz `listRolesByIds`)再内存匹配分组。
4. **分页**:`audit_log`/`ai_run`/`notification` 这类增长表,深分页换
   `cursorPage`(`GET /audit-logs/cursor`、`GET /ai/runs/cursor`、
   `GET /notifications/cursor` 已提供基于 `id` 的 keyset 接口,旧 OFFSET 接口
   保留兼容);单表浅分页要省一次 `Count` 往返用 `q.paged()`(见 §3.6,`listUsers` 已用)。
5. **PostgreSQL 池指标**:`db.StoreEnv` 在 postgres 模式下堆上创建
   `zent.sql_pool_metrics.Bridge` 并用 `opts.metrics = bridge.metrics(PgPool.Metrics)`
   挂进连接池(`slow_query_threshold_ms = 500`,`preserve_prepared_on_reset`
   保持默认 `false`)。`/metrics` 在原有指标后追加 `bridge.writePrometheus(..., "pg", pool.stats())`
   输出的 `zent_pool_*` 与 `zent_slow_query_*` 指标(带 `pool="pg"` 标签);
   SQLite 模式 `pg_pool`/`pg_bridge` 为 null,不输出这些指标。`deinit` 必须先
   `pool.deinit()` 再 `allocator.destroy(bridge)`(池回调持有 bridge 指针)。
6. **编译期**:zig 本地 path 依赖缓存以 fingerprint 为键,升级 zmodu/
   zent 后如遇「改了没生效」,用 `zig build --summary all` 确认是否
   重编译,必要时 `ZIG_GLOBAL_CACHE_DIR=/tmp/x` 强制全量。

---

## 6. 测试

- 入口 `src/tests.zig`(build.zig 的 test step,`zig build test`)。
- 用 `openMemory()`(SQLite `:memory:` + 全量迁移)起环境:

  ```zig
  test "order: ..." {
      const allocator = std.testing.allocator;
      var env = try openMemory(allocator);
      defer env.deinit();
      var store = order.persistence.OrderStore.init(allocator, env.client);
      // ... 断言
  }
  ```

- HTTP 层用 `zmodu.http.Testkit.dispatch` 不开 socket,同套
  store/svc 装配后 `registerRoutes` 再 dispatch,断言状态码与响应体。
- 约定:
  - 新增持久化方法务必配往返断言(写入 → 读回 → 释放);
  - 引用未调用的函数不会触发其类型检查(Zig 延迟分析),新方法要么被
    调用、要么补测试,否则编译错误会被藏起来(本项目 `quotaForUser`
    曾因此被 `Sum→f64` 破坏而无人察觉);
  - 提交前 `zig fmt --check src/` + `zig build` + `zig build test`。

---

## 7. 常见陷阱速查

| 陷阱 | 正确做法 |
|---|---|
| arena 释放 gpa 分配 | Row.free 一律用 store.allocator |
| `@intCast(f64)` | 用 `@intFromFloat` |
| 条件更新不看行数 | 检查 `Save()/Exec()` 返回值,0 行即冲突 |
| 两步写无事务 | `beginTx` + `commit`,defer deinit 兜底回滚 |
| 排序列直接拼 SQL | schema 字段白名单 + `paginatedWithOptions` 二次校验 |
| `Where` 传动态 slice | zent ≥ v0.29.7 支持 `[]sql.Predicate`;旧版本用元组 |
| 升级依赖后缓存假象 | `--summary all` / 换 global cache 验证真实编译 |
| 敏感列全行读出 | `q.Select` 列投影 |
| 循环逐条写 | `IN (...)` 批量 UPDATE / `BulkInsert`(`batchCreate` 是 N 次单插) |
| 手搓 `_ = try` CRUD builder 链 | 单表固定字段用 `crud.create/update/delete`;释放用 `client.x.deinitRow`/`deinitRows`;条件可选字段保留 `if`+`setFieldValue` |
| 服务端外呼未校验 | 写入口 + 出站前过 `url_guard`(SSRF 基线) |
| handler 静默 return | 返回 error,交 dispatcher 记 last_error 重试 |
| 跨分配器 free | 用产出者的 allocator(见 `freeSession`) |
| 未引用函数的编译错误 | 补测试激活该路径 |

---

## 8. 发版与 CI

- 三个构建产物:服务 `zig build run`、管理 CLI `zig build admin`
  (`create-admin --email ...`)、测试 `zig build test`。
- CI(.github/workflows/ci.yml)在 push main 时按
  `zig_ws/{zmodu,zent}` 兄弟布局重建依赖后跑 fmt + build + test,
  以及前端 typecheck + build;发版前保证 CI 绿。
- 发版流程:更新 `CHANGELOG.md` → bump `build.zig.zon` version →
  `chore(release): vX.Y.Z` 提交 → `git tag vX.Y.Z` → push → 
  `gh release create`(notes 取 CHANGELOG)。
