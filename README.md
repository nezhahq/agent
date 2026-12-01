# Nezha Agent
  
Agent of Nezha Monitoring

## Legacy Windows compatibility builds

Each release includes three extra Windows binaries cross-compiled with patched Go toolchains. The source is identical to the official binaries and uses the same gRPC/proto protocol, so the latest [nezha](https://github.com/nezhahq/nezha) server needs no changes.

| Asset | Toolchain | Supported systems |
| --- | --- | --- |
| `nezha-agent_windows_386_win2003.zip` | go-legacy-winxp 1.27.4 (PE 5.1) | Server 2003 / 2008, 32-bit (also newer 32-bit Windows) |
| `nezha-agent_windows_amd64_win2003.zip` | go-legacy-winxp 1.27.4 (PE 5.1) | Server 2003 / 2008, 64-bit (also newer 64-bit Windows) |
| `nezha-agent_windows_amd64_win2012.zip` | XTLS/go-win7 1.27.4 (NT 6.1-6.3) | Server 2008 R2 / 2012 / 2012 R2, 64-bit |
| `nezha-agent_windows_amd64.zip` | official Go 1.26 | Server 2016 / 2019, 64-bit |
| `nezha-agent_linux_amd64.zip` | official Go 1.26 | CentOS 8 x86-64 (CGO_ENABLED=0, static) |
| `nezha-agent_linux_arm64.zip` | official Go 1.26 | CentOS 8 aarch64 (CGO_ENABLED=0, static) |

Prefer the official Go binaries; use the patched ones only when the official binary cannot start. The patched toolchains are community maintained and have been smoke-tested on XP/Server 2003/Win7, but should still be verified on the target machine, especially Server 2003 x64 and TLS-enabled connections.

Background: official Go 1.11+ requires Windows 7+, and Go 1.21+ requires Server 2016+, while this project's `go.mod` requires Go 1.26. No single official-Go binary can cover Server 2003/2008/2012.

These binaries are built with `-X main.noSelfUpdate=true` so they cannot self-update to an official-Go binary that would fail to start on legacy systems. Upgrade manually with the `-win2003` / `-win2012` assets.

## Contributors

<!--GAMFC_DELIMITER--><a href="https://github.com/naiba" title="naiba"><img src="https://avatars.githubusercontent.com/u/29243953?v=4" width="50;" alt="naiba"/></a>
<a href="https://github.com/uubulb" title="UUBulb"><img src="https://avatars.githubusercontent.com/u/35923940?v=4" width="50;" alt="UUBulb"/></a>
<a href="https://github.com/funnyzak" title="Leon"><img src="https://avatars.githubusercontent.com/u/2562087?v=4" width="50;" alt="Leon"/></a>
<a href="https://github.com/zhangnew" title="zhangnew"><img src="https://avatars.githubusercontent.com/u/9146834?v=4" width="50;" alt="zhangnew"/></a>
<a href="https://github.com/AEnjoy" title="AEnjoy"><img src="https://avatars.githubusercontent.com/u/37976919?v=4" width="50;" alt="AEnjoy"/></a>
<a href="https://github.com/AkkiaS7" title="Akkia"><img src="https://avatars.githubusercontent.com/u/68485070?v=4" width="50;" alt="Akkia"/></a>
<a href="https://github.com/wwng2333" title=":D"><img src="https://avatars.githubusercontent.com/u/17147265?v=4" width="50;" alt=":D"/></a>
<a href="https://github.com/DarcJC" title="Darc Z."><img src="https://avatars.githubusercontent.com/u/53445798?v=4" width="50;" alt="Darc Z."/></a>
<a href="https://github.com/geniucker-dev" title="Geniucker Zhu"><img src="https://avatars.githubusercontent.com/u/165345526?v=4" width="50;" alt="Geniucker Zhu"/></a>
<a href="https://github.com/yuanweize" title="IYUANWEIZE"><img src="https://avatars.githubusercontent.com/u/30067203?v=4" width="50;" alt="IYUANWEIZE"/></a>
<a href="https://github.com/NewbieOrange" title="NewbieOrange"><img src="https://avatars.githubusercontent.com/u/7200314?v=4" width="50;" alt="NewbieOrange"/></a>
<a href="https://github.com/ryrenz" title="Ryrenz"><img src="https://avatars.githubusercontent.com/u/163799701?v=4" width="50;" alt="Ryrenz"/></a>
<a href="https://github.com/pexcn" title="pexcn"><img src="https://avatars.githubusercontent.com/u/4590439?v=4" width="50;" alt="pexcn"/></a>
<a href="https://github.com/elysia-best" title="Yinan Qin"><img src="https://avatars.githubusercontent.com/u/39023210?v=4" width="50;" alt="Yinan Qin"/></a>
<a href="https://github.com/nowubh" title="mou"><img src="https://avatars.githubusercontent.com/u/22713482?v=4" width="50;" alt="mou"/></a>
<a href="https://github.com/miaojior" title="miaojior"><img src="https://avatars.githubusercontent.com/u/79573934?v=4" width="50;" alt="miaojior"/></a>
<a href="https://github.com/xream" title="xream"><img src="https://avatars.githubusercontent.com/u/1210282?v=4" width="50;" alt="xream"/></a>
<a href="https://github.com/xykt" title="xykt"><img src="https://avatars.githubusercontent.com/u/152045469?v=4" width="50;" alt="xykt"/></a>
<a href="https://github.com/zhdsmy" title="zhdsmy"><img src="https://avatars.githubusercontent.com/u/8348149?v=4" width="50;" alt="zhdsmy"/></a>
<a href="https://github.com/matchch" title="卖女孩的小火柴"><img src="https://avatars.githubusercontent.com/u/44471469?v=4" width="50;" alt="卖女孩的小火柴"/></a>
<a href="https://github.com/liuran001" title="baka"><img src="https://avatars.githubusercontent.com/u/32791471?v=4" width="50;" alt="baka"/></a>
<a href="https://github.com/akiasprin" title="kevi"><img src="https://avatars.githubusercontent.com/u/25278728?v=4" width="50;" alt="kevi"/></a><!--GAMFC_DELIMITER_END-->
