# 实现概览

本文说明各阶段做什么、模块如何分工，以及实现必须满足的约束。它面向使用者和二次开发者，
不讨论数据来源。

## 数据流

```
内容密钥 --+--> 标签(tag) --> kdContext --> state --> 模板 --> 明文
           +--> arena ---------^
```

tag 与 arena 是两条独立支路，在上下文阶段汇合。模板一旦生成就自包含：只要有模板与密文，
就不再需要内容密钥或设备身份。

## 阶段与模块

| 阶段 | 模块 | 输入 | 输出 | 要点 |
| --- | --- | --- | --- | --- |
| tail1 PRF | `misuzu.prf` | device_infos（8..80 字节） | 18 字节 tail1 | 纯整数运算，两段式白盒 PRF |
| 标签 | `misuzu.tag` | 内容密钥 + 设备身份 | 16 字节 tag | SHA-1 派生 key1，AES-CBC 逐层解包 |
| arena | `misuzu.deep` | 内容密钥 | 10,684 字节镜像 | 输入是密钥解包后的四段材料 |
| 上下文 | `misuzu.ctx` | tag + arena 两个槽位字 | 32 KiB kdContext | 生成 256 字节置换与 S-box |
| 状态 | `misuzu.band` | 上下文 + arena | 8,448 字节 state | 直线整数程序，约 0.5 ms |
| 模板 | `misuzu.template` | 上下文 + 状态 | 41,264 字节 blob | 头部五字 + 上下文 + 状态 |
| 解码 | `misuzu.decode` | 模板 + 密文 | 明文 | 按 16 字节分组推进状态 |

公共入口都在 `misuzu/__init__.py`：`ContentKey`、`Arena`、`DeviceIdentity`、`build_template`、
`build_template_bytes`、`Template`、`decrypt_template`。

## 约束与保证

- **纯 Python**：不加载原生库、不启动子进程、不做系统调用；运行时零第三方依赖。
- **离线**：任何阶段都不访问网络，不下载数据。
- **确定性**：同样的输入永远得到同样的字节；没有随机数、时间戳或环境相关分支。
- **无默认身份**：标签推导所需的设备材料必须显式给出，缺失时抛 `TagError`，不会退回到
  某个内置值。
- **模板自包含**：`Template.parse()` 读回的模板可直接解密，不再依赖密钥或身份。
- **错误类型固定**：`ContentKeyError`、`ArenaError`、`TagError`、`BandError`、`TemplateError`
  都是 `MisuzuError` 的子类，调用方可以按类型分支。

## 测试

```sh
PYTHONPATH=. python3 -m unittest discover -s tests   # 59 个用例
```

用例只使用合成输入（自建内容密钥与设备身份），覆盖：模板长度与魔数、标签落在
kdContext 起始 16 字节、推导 arena 与显式传入的 arena 逐字节一致、缺身份时的错误类型、
显式标签时跳过推导、状态长度、解码往返，以及命令行端到端行为。不依赖任何样本数据。

## 性能参考

在普通 x86-64 笔记本的 WSL2 上测得（Python 3.11）：

| 操作 | 耗时 |
| --- | --- |
| `import misuzu` | 约 35 ms |
| arena 推导（热态） | 约 3.5 ms |
| arena 推导（进程内首次） | 约 11 ms |
| 状态阶段 | 约 0.5 ms |
| `build_template`（传入 arena） | 约 6 ms |
| `build_template`（推导 arena） | 约 13 ms |
| 单样本解密（约 1 MB 密文） | 约 70 ms |

模板可以序列化缓存：一次 `build_template` 之后反复 `Template.parse()` + 解密，比反复构建便宜得多。
