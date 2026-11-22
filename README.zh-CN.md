# Misuzu

纯 Python 重建 Apple KD 解密流水线。输入一份内容密钥（content key），即可推导出
专辑标签（tag）、10,684 字节的 arena 与 41,264 字节的模板（template）；把该模板与一段
密文样本交给解码器，就能还原明文。整个过程不需要原生库、模拟器或子进程。

```
内容密钥 --+--> tag --> kdContext --> state --> 模板 --> 明文
           +--> arena ------^
```

arena 既可以外部提供（抓包、设备 seed、两个槽位字），也可以由内容密钥推导，
因此只给一份内容密钥就足以走完全流程。

## 适用范围

- 纯 Python 3.10+ 实现，运行时零依赖；不加载原生库、不启动子进程、不访问网络。
- 输出是字节级确定性的：同样的输入永远得到同样的 arena、上下文、状态与模板。
- 面向格式互操作、数据可移植性与安全研究；仓库内不含任何 Apple 代码或二进制。

## 安装

```sh
python3 -m pip install .            # 常规安装
python3 -m pip install -e .         # 开发模式（可编辑安装）
misuzu selftest                     # 内置加密向量自检
```

需要 Python 3.10 或更新版本；没有任何运行时依赖。

## 快速上手（Python API）

```python
import misuzu

key = misuzu.ContentKey.parse("probe.key")      # 452 字节，原始或 base64 均可

identity = misuzu.DeviceIdentity.from_json("identity.json")

result = misuzu.build_template(key, identity=identity)         # arena 由内容密钥推导
result = misuzu.build_template(key, arena, identity=identity)  # 或者传入已知 arena

blob = result.to_bytes()                        # 41,264 字节模板
plaintext = result.decrypt(sample)              # 用这份模板解任意样本
```

arena 推导约 3.5 ms；进程内第一次调用约 11 ms（含字节码编译）。
除此之外不需要任何外部数据，所以内容密钥确实是唯一输入。

如果专辑标签已知，可以跳过标签推导：

```python
misuzu.build_template(key, arena, tag=bytes.fromhex("..."))
```

设备也可以用 8 字节 seed（即 arena 里两个有意义的字）或直接给出这两个字来描述：

```python
arena = misuzu.Arena.from_seed_hex("0011223344556677")  # 任意 8 字节 seed
arena = misuzu.Arena.from_pair(0x4B3B6997, 0x9ACB3438)   # 原始槽位字
arena = misuzu.Arena.from_content_key(key, identity=identity)  # 等价于 build_template(key)
```

## 命令行

```sh
misuzu selftest                                # 内置加密向量
misuzu tag    probe.key --identity identity.json -v
misuzu arena  probe.key --identity identity.json -o dev.arena
misuzu build  probe.key --identity identity.json -o album.tpl -v
misuzu build  probe.key --identity identity.json --arena dev.arena -o album.tpl
misuzu build  probe.key --identity identity.json --seed 0011223344556677 -o album.tpl
misuzu build  probe.key --identity identity.json --pair 183,947 -o album.tpl
misuzu info   album.tpl                        # 头部、标签、状态字段
misuzu decrypt album.tpl sample.bin -o out.bin -v
```

## 设备身份

标签推导需要设备密钥材料，而库内没有任何默认身份：所有产出或校验标签的命令都必须
给 `--identity FILE`，`build_template()` 必须给 `identity=`。如果各项材料是分开的，
仍可用 `--android-id`、`--device-id`、`--cert`、`--cert-oid` 逐个传入。
JSON 的键是 `android_id`、`device_id`，以及 `cert_oid` 或指向 DER 证书的 `cert_path`。

## arena 推导

arena 不是必须抓取的数据：它由内容密钥决定。推导在包内完成，因此离线、确定性、
不需要任何外部文件。

## 阶段一览

| 阶段 | 模块 | 输入 | 输出 |
| --- | --- | --- | --- |
| tail1 PRF | `misuzu.prf` | device_infos 字符串（8..80 字节） | 18 字节 tail1 |
| 标签 | `misuzu.tag` | 内容密钥 + 设备身份 | 16 字节 tag |
| arena | `misuzu.deep` | 内容密钥 | 10,684 字节 arena |
| 上下文 | `misuzu.ctx` | 标签 + arena 的两个槽位字 | 32 KiB kdContext |
| 状态 | `misuzu.band` | 上下文 + arena | 8,448 字节 state |
| 模板 | `misuzu.template` | 上下文 + 状态 | 41,264 字节 blob |
| 解码 | `misuzu.decode` | 模板 + 密文 | 明文 |

## 数据布局

内容密钥，452 字节：两个格式字节 `00 05`，随后是大端载荷长度 448，再往后是 28 个 AES
分组包裹的密钥材料。

arena，10,684 字节：一个不透明的镜像，其中起作用的字由内容密钥决定，所以它可以推导，
而不必外部提供。

模板，41,264 字节：

| 偏移 | 大小 | 内容 |
| --- | --- | --- |
| 0x0000 | 8 | 魔数 `TMPL0001` |
| 0x0008 | 40 | 五个小端 u64：rcx、rax、rdx、r9、rbp |
| 0x0030 | 32768 | kdContext，前 16 字节即专辑标签 |
| 0x8030 | 8448 | 解密状态 |

## 测试

```sh
PYTHONPATH=. python3 -m unittest discover -s tests   # 59 个用例
```

测试完全自足：用例自己构造内容密钥与设备身份，检查结构与确定性（模板长度与魔数、
标签位置、推导 arena 与显式传入的 arena 一致、无默认身份、状态长度、往返解密）。
不需要任何样本数据，因此发行包里也不必附带样本就能跑测试。

## 性能与常见问题

- 第一次调用略慢：首次约 11 ms（内核字节码编译），之后单次约 3.5 ms。
- `ImportError` 或找不到包：用 `pip install .` 安装，或设置 `PYTHONPATH` 指向仓库根目录。
- `MisuzuError` 子类：`ContentKeyError`（密钥格式/长度）、`ArenaError`（arena 不可用）、
  `TagError`（标签推导失败，通常是设备材料不对）、`BandError`（状态阶段执行失败）、
  `TemplateError`（模板结构校验失败）。

## 文档

| 文件 | 内容 |
| --- | --- |
| `docs/ARCHITECTURE.zh-CN.md` | 逐阶段概览与实现约束 |

英文文档：`README.md`。

## 许可

MIT，见 `LICENSE`。本实现用于互操作与安全研究，请自行确认在所在地的合法用途与授权范围。
