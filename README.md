# WAF 业务自适应规则优化

基于 OWASP CRS 与 ModSecurity 的课程实验。比较冻结策略与候选策略在同一批请求上的误拦和漏放，并用业务断言、发布验收与回滚限制错误更新。

- [最终报告 PDF](docs/report.pdf) 与 [可编辑原稿](docs/report.md)。原稿末尾的本地证据索引指向原始实验工作区，并非本仓库全部随附。
- `lab/adaptive/`：受限规则生成、契约、分析、验收与版本事务的核心源码。
- `lab/policy/`、`lab/templates/`：实验门槛及候选规则模板。
- `lab/`：绑定回环端口的实验网关配置、离线时间切分与结构特征评估代码。
- `evidence/`：最终批次的汇总复核回执，不含逐请求记录。

本仓库是筛选后的课程交付版。未附原始数据集、逐请求日志、重放语料、本机配置、下载工具及运行时。基线和第一阶段辅助模块仅保留上述源码使用的函数，不包含完整在线回放流程；依赖原始语料的历史实验不能仅用此仓库重现。

## 验证

在 `lab` 目录，用 Python 3.11 或以上版本运行离线单元测试，不需要 Docker、账号或原始数据。

```powershell
python -m unittest discover -p "test_*.py"
```

仅启动本地基线网关可在同一目录使用 `docker compose --env-file images.lock.env up -d`；结束后使用 `docker compose --env-file images.lock.env down`。

## 结论

受控业务中已经观察到一次规则发布的净收益，并独立验证了回滚恢复。冻结后的同业务独立网关对照未复现新增检出，不能据此主张对未知生产业务的泛化。
