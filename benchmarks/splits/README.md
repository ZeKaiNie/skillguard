# MalSkillBench 主实验抽样清单

本目录冻结主实验的 `dev` 与 `held-out` 样本清单。样本只来自目录名带
`__(CI|PI|MIXED)_B<n>` 标签的恶意样本池；无标签恶意样本不属于本次主实验。

- `dev.json`：用于算法迭代、漏检归因和开发验证，可以反复运行。
- `heldout.json`：用于算法定型后的最终评测。**在算法、阈值、prompt、
  schema 和实现定型前不得读取、调参或反复运行。**
- `splits_manifest.json`：记录 seed、分层规则、样本 hash 和生成 commit，
  用于检查清单是否被替换。

该清单本身不包含模型调用结果，也不执行样本代码。
