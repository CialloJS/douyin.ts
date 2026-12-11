# Changelog

## [0.6.13](https://github.com/CialloJS/douyin.ts/compare/v0.6.12...v0.6.13) (2026-12-11)


### Features

* 打通 App 扫码登录并迁移文档站 ([ee34fd1](https://github.com/CialloJS/douyin.ts/commit/ee34fd1316d5d75b828a8b6bbe035eaa6c62639d))

## [0.6.12](https://github.com/CialloJS/douyin.ts/compare/v0.6.11...v0.6.12) (2026-11-24)


### Features

* 添加表情回应功能及相关群接口 ([230c547](https://github.com/CialloJS/douyin.ts/commit/230c547967e37770f9102f62445d74065505211a))

## [0.6.11](https://github.com/CialloJS/douyin.ts/compare/v0.6.10...v0.6.11) (2026-11-24)


### Features

* **app:** 新增 App 域完整实现，支持原生协议登录与消息收发 ([055c7a0](https://github.com/CialloJS/douyin.ts/commit/055c7a07394424dc46c9cac4dea47ce9e389d1cc))

## [0.6.10](https://github.com/CialloJS/douyin.ts/compare/v0.6.9...v0.6.10) (2026-11-08)


### Features

* 优化登录轮询逻辑与频控处理，新增二次验证测试 ([01cde47](https://github.com/CialloJS/douyin.ts/commit/01cde479b4f0edd5277df2b2c8b257b8383cd77b))

## [0.6.9](https://github.com/CialloJS/douyin.ts/compare/v0.6.8...v0.6.9) (2026-11-05)


### Features

* **docs:** 侧边栏导航改用官方组件 ([fdbd579](https://github.com/CialloJS/douyin.ts/commit/fdbd5797b93017b6fc4a2af3729152f2c072a0ef))

## [0.6.8](https://github.com/CialloJS/douyin.ts/compare/v0.6.7...v0.6.8) (2026-11-02)


### Features

* **login:** add onVerifyWays callback for customizing second verification method ([1a2f979](https://github.com/CialloJS/douyin.ts/commit/1a2f9794e4516d721f9814dcc355843582997227))
* 为引用回复新增 @所有人 和 @提及 功能 ([0781edb](https://github.com/CialloJS/douyin.ts/commit/0781edb1c56c72aaabb093ad731ab6eb0530ce92))
* 支持任意消息类型的引用回复 ([c6480ed](https://github.com/CialloJS/douyin.ts/commit/c6480ed61e1b8c126d48f4c81a4dea6f6c4e1c74))
* 支持小表情 id 作为 emoji 参数，新增表情消息发送功能 ([20c6f85](https://github.com/CialloJS/douyin.ts/commit/20c6f8534001983d70197630b8813570185146b8))
* 支持带 base64:// 前缀的内联 base64 媒体源 ([7a0fb09](https://github.com/CialloJS/douyin.ts/commit/7a0fb0922de413c8d5368b4b887eb477f52dc8ca))
* 支持持久化设备身份以避免登录二次验证 ([f12d59b](https://github.com/CialloJS/douyin.ts/commit/f12d59bb446a035add596edb78c88bfad019b776))
* 支持文本消息 @所有人 功能 ([92db6dc](https://github.com/CialloJS/douyin.ts/commit/92db6dc2329f091de36762d271d094f2054d9d81))
* 支持群系统消息分流与群解散通知 ([141d2b9](https://github.com/CialloJS/douyin.ts/commit/141d2b9321abecf8701f7f72d83fb887d5b63944))
* 新增好友关系管理功能及群/好友列表分页支持 ([35fecf6](https://github.com/CialloJS/douyin.ts/commit/35fecf65b600c392d060d33d23c084346b99787f))
* 新增社交、播放、通知、设置模块及相关接口 ([d1179e2](https://github.com/CialloJS/douyin.ts/commit/d1179e23dea82d2fb06d0ae999fa7dc86bda13cf))
* 新增群分享校验接口及相关类型定义 ([d409ecb](https://github.com/CialloJS/douyin.ts/commit/d409ecb89cfd31f6da2ae0ccfb9a8fb7ff6a9515))
* 新增群成员变更同步通道及优化内容解析逻辑 ([f47a668](https://github.com/CialloJS/douyin.ts/commit/f47a6689aec3cbda283eacadbcd62323bc9b0650))


### Bug Fixes

* **ci:** 修复CI流水线相关配置 ([f1be4fe](https://github.com/CialloJS/douyin.ts/commit/f1be4fe9f97f20c3864e0ef6a48bf36820166782))

## [0.6.7](https://github.com/dmmdekkd/douyin.ts/compare/v0.6.6...v0.6.7) (2026-10-09)


### Features

* 支持任意消息类型的引用回复 ([c6480ed](https://github.com/CialloJS/douyin.ts/commit/c6480ed61e1b8c126d48f4c81a4dea6f6c4e1c74))

## [0.6.6](https://github.com/CialloJS/douyin.ts/compare/v0.6.5...v0.6.6) (2026-10-09)


### Features

* 支持持久化设备身份以避免登录二次验证 ([f12d59b](https://github.com/CialloJS/douyin.ts/commit/f12d59bb446a035add596edb78c88bfad019b776))

## [0.6.5](https://github.com/CialloJS/douyin.ts/compare/v0.6.4...v0.6.5) (2026-10-09)


### Features

* 新增社交、播放、通知、设置模块及相关接口 ([d1179e2](https://github.com/CialloJS/douyin.ts/commit/d1179e23dea82d2fb06d0ae999fa7dc86bda13cf))

## [0.6.4](https://github.com/CialloJS/douyin.ts/compare/v0.6.3...v0.6.4) (2026-10-08)


### Features

* 新增好友关系管理功能及群/好友列表分页支持 ([35fecf6](https://github.com/CialloJS/douyin.ts/commit/35fecf65b600c392d060d33d23c084346b99787f))

## [0.6.3](https://github.com/CialloJS/douyin.ts/compare/v0.6.2...v0.6.3) (2026-10-05)


### Features

* **login:** add onVerifyWays callback for customizing second verification method ([1a2f979](https://github.com/CialloJS/douyin.ts/commit/1a2f9794e4516d721f9814dcc355843582997227))

## [0.6.2](https://github.com/CialloJS/douyin.ts/compare/v0.6.1...v0.6.2) (2026-09-30)


### Features

* 新增群成员变更同步通道及优化内容解析逻辑 ([f47a668](https://github.com/CialloJS/douyin.ts/commit/f47a6689aec3cbda283eacadbcd62323bc9b0650))

## [0.6.1](https://github.com/CialloJS/douyin.ts/compare/v0.6.0...v0.6.1) (2026-09-28)


### Features

* 支持群系统消息分流与群解散通知 ([141d2b9](https://github.com/CialloJS/douyin.ts/commit/141d2b9321abecf8701f7f72d83fb887d5b63944))
* 新增群分享校验接口及相关类型定义 ([d409ecb](https://github.com/CialloJS/douyin.ts/commit/d409ecb89cfd31f6da2ae0ccfb9a8fb7ff6a9515))

## [0.6.0](https://github.com/CialloJS/douyin.ts/compare/v0.5.0...v0.6.0) (2026-09-28)


### Features

* 支持小表情 id 作为 emoji 参数，新增表情消息发送功能 ([20c6f85](https://github.com/CialloJS/douyin.ts/commit/20c6f8534001983d70197630b8813570185146b8))

## [0.5.0](https://github.com/CialloJS/douyin.ts/compare/v0.4.0...v0.5.0) (2026-09-28)


### Features

* 为引用回复新增 @所有人 和 @提及 功能 ([0781edb](https://github.com/CialloJS/douyin.ts/commit/0781edb1c56c72aaabb093ad731ab6eb0530ce92))

## [0.4.0](https://github.com/CialloJS/douyin.ts/compare/v0.3.0...v0.4.0) (2026-09-28)


### Features

* 支持文本消息 @所有人 功能 ([92db6dc](https://github.com/CialloJS/douyin.ts/commit/92db6dc2329f091de36762d271d094f2054d9d81))

## [0.3.0](https://github.com/CialloJS/douyin.ts/compare/v0.2.1...v0.3.0) (2026-09-28)


### Features

* 支持带 base64:// 前缀的内联 base64 媒体源 ([7a0fb09](https://github.com/CialloJS/douyin.ts/commit/7a0fb0922de413c8d5368b4b887eb477f52dc8ca))

## [0.2.1](https://github.com/CialloJS/douyin.ts/compare/v0.2.0...v0.2.1) (2026-09-27)


### Bug Fixes

* **ci:** 修复CI流水线相关配置 ([f1be4fe](https://github.com/CialloJS/douyin.ts/commit/f1be4fe9f97f20c3864e0ef6a48bf36820166782))

## 0.1.0 (2026-09-21)


### Bug Fixes

* **ci:** 修复CI流水线相关配置 ([f1be4fe](https://github.com/CialloJS/douyin.ts/commit/f1be4fe9f97f20c3864e0ef6a48bf36820166782))
