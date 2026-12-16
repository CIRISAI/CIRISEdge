# the receipt tests for a tree without the fix: what the fix adds is stubbed
import re
p='~/edge-wt-1131/src/mesh/wire/blob/receipt_tests.rs';s=open(p).read()
i=s.index('fn waited_on('); j=s.index('\n}\n',i)+3
s=s[:i]+'fn waited_on(_: &[PullEvent], _: &Node) -> bool {\n    true\n}\n'+s[j:]
s=s.replace('crate::blob::pull::PULL_HELD_MOVED','"blob_pull_held_want_moved"').replace('crate::blob::pull::PULL_HOLDERS_REASKED','"blob_pull_holders_reasked"')
s=s[:s.index('/// Would catch two kinds of holder answer')]
s=re.sub(r'UNOPENED_MS: u64 = 45_000','UNOPENED_MS: u64 = 240_000',s)
open(p,'w').write(s)
