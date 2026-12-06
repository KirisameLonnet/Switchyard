export const MAX_DNS_RULE_FILE_BYTES = 1024 * 1024;
export const DNS_RULE_FILE_TOO_LARGE_MESSAGE = '文件超过 1 MiB，请拆分或精简后再上传。';

export function dnsRuleFileSizeError(size: number): string | undefined {
  return size > MAX_DNS_RULE_FILE_BYTES ? DNS_RULE_FILE_TOO_LARGE_MESSAGE : undefined;
}
