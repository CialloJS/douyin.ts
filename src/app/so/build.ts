/** android/os/Build 与 Build$VERSION 静态字段：badger 靠 GetStaticFieldID 采集，缺值报告退化成骨架 */
import type { Dev } from '../types.js'

/** 字段名与 Java 侧完全一致，值按画像自洽推导 */
export function buildOf (dev: Dev): Record<string, string | number | boolean> {
  const x86 = dev.hostAbi.startsWith('x86')
  const abi = x86 ? 'x86_64' : 'arm64-v8a'
  const code = x86 ? 'generic_x86_64' : 'generic'
  return {
    MODEL: dev.deviceType,
    BRAND: dev.deviceBrand,
    MANUFACTURER: dev.deviceBrand,
    DEVICE: code,
    PRODUCT: code,
    BOARD: code,
    HARDWARE: x86 ? 'ranchu' : 'qcom',
    DISPLAY: dev.build,
    ID: dev.build,
    INCREMENTAL: dev.build,
    FINGERPRINT: `${dev.deviceBrand}/${code}/${code}:${dev.osVersion}/${dev.build}/${dev.build}:userdebug/test-keys`,
    TAGS: 'test-keys',
    TYPE: 'userdebug',
    HOST: 'abfarm',
    USER: 'android-build',
    BOOTLOADER: 'unknown',
    RADIO: 'unknown',
    SERIAL: 'unknown',
    CPU_ABI: abi,
    CPU_ABI2: '',
    // 构建时间：固定值即可，取 2022-05-02 与 build 号同期
    TIME: 1651449600000,
    SDK_INT: dev.osApi,
    RELEASE: dev.osVersion,
    CODENAME: 'REL',
    PREVIEW_SDK_INT: 0,
    BASE_OS: '',
  }
}
