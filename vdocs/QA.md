# 问题：rejectReadOnly 这个参数怎么开启，然后功能是什么？

## 答案

### 1. 如何开启 rejectReadOnly 参数

在MySQL连接DSN字符串中添加 `rejectReadOnly=true` 参数：

```go
dsn := "user:password@tcp(localhost:3306)/database?rejectReadOnly=true"
db, err := sql.Open("mysql", dsn)
```

### 2. 参数配置信息

- **类型**: `bool`
- **有效值**: `true`, `false`
- **默认值**: `false`
- **配置字段**: `Config.RejectReadOnly`

### 3. 功能详解

`rejectReadOnly=true` 会让驱动程序拒绝只读连接。这个功能专门用于解决MySQL集群自动故障转移期间可能出现的竞态条件问题。

#### 3.1 工作机制

根据源码 `packets.go:601-610`，当启用此参数时：

1. **错误检测**: 驱动监听以下MySQL只读相关错误码：
   - `1792`: ER_CANT_EXECUTE_IN_READ_ONLY_TRANSACTION  
   - `1290`: ER_OPTION_PREVENTS_STATEMENT (Aurora故障转移期间返回)
   - `1836`: ER_READ_ONLY_MODE

2. **连接处理**: 当检测到只读错误时：

   ```go
   if (errno == 1792 || errno == 1290 || errno == 1836) && mc.cfg.RejectReadOnly {
       // 关闭只读连接，抛出 driver.ErrBadConn
       // database/sql 会自动创建新连接并重试
   }
   ```

3. **自动重试**: `database/sql` 包捕获 `driver.ErrBadConn` 错误后会自动：
   - 丢弃当前只读连接
   - 创建新的可写连接  
   - 在新连接上重试操作

#### 3.2 应用场景

主要用于 **MySQL集群故障转移场景**，例如：

- **AWS Aurora MySQL集群**: 故障转移期间，客户端可能连接到只读副本
- **主从复制环境**: 主库故障后，应用可能连接到只读从库
- **读写分离架构**: 确保写操作不会被分配到只读节点

#### 3.3 解决的问题

**竞态条件**: 在自动故障转移过程中，如果主库恢复上线的时机刚好与故障转移启动时机重合，MySQL应用可能会：

- 连接到只读副本而不是新的主库
- 所有写操作失败
- 应用卡住直到重启

启用 `rejectReadOnly=true` 后，驱动会自动处理这种情况，确保应用始终能够执行写操作。

#### 3.4 测试验证

根据 `driver_test.go:2291-2322` 中的测试代码：

```go
// 不启用 rejectReadOnly - 写操作会失败
db.Exec("SET SESSION TRANSACTION READ ONLY")
_, err := db.Exec("DROP TABLE test") // 会失败

// 启用 rejectReadOnly - database/sql 自动重试成功  
dsn += "&rejectReadOnly=true"
db.Exec("SET SESSION TRANSACTION READ ONLY")  
db.Exec("DROP TABLE test") // 自动在新连接上成功执行
```

### 4. 注意事项

- 这是一个相对罕见的情况，通常只在特定的集群故障转移场景中需要
- 启用此参数会在检测到只读连接时增加额外的连接创建开销
- 适合对数据一致性和写可用性要求较高的应用场景
