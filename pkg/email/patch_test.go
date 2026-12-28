// Copyright 2017 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package email

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/google/syzkaller/pkg/aflow/ai"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParsePatch(t *testing.T) {
	for _, test := range tests {
		t.Run(test.title, func(tt *testing.T) {
			diff := ParsePatch([]byte(test.text))
			assert.Equal(tt, test.diff, diff, "diff mismatch")
		})
	}
}

func TestParsePatchManyLines(t *testing.T) {
	// A patch made of many short lines must be parsed in linear time and memory:
	// incoming emails are untrusted, and building the diff by string concatenation
	// used to allocate over 1 GB for this 64 KB input.
	msg := "--- a/f\n+++ b/f\n@@ -1 +1 @@\n" + strings.Repeat("+\n", 32<<10)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	diff := ParsePatch([]byte(msg))
	runtime.ReadMemStats(&after)
	require.Equal(t, msg, diff)
	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(16<<20), "ParsePatch allocated too much")
}

var tests = []struct {
	text  string
	title string
	diff  string
}{
	{
		text: `
So that's my patch
diff --git a/foo/bar/foobar.c b/foo/bar/foobar.c
--- a/foo/bar/foobar.c
+++ b/foo/bar/foobar.c
@@ -2,7 +2,7 @@
         u32 chars = len;
         int not_chars;

-        if (!len)
+        if (!len || !ln)
                 return 1;

         return 0;
 
Watch out for the empty lines!
`,
		title: ``,
		diff: `diff --git a/foo/bar/foobar.c b/foo/bar/foobar.c
--- a/foo/bar/foobar.c
+++ b/foo/bar/foobar.c
@@ -2,7 +2,7 @@
         u32 chars = len;
         int not_chars;

-        if (!len)
+        if (!len || !ln)
                 return 1;

         return 0;
 
`,
	},
	{
		text: `
commit 7bdb59aaaaaa4bd7161adc8f923cdef10f2638d1
Author: Some foo-bar áš <foo@bar.com>
Date:   Tue Feb 7 17:44:54 2017 +0100

    net/tcp: fix foo()
    
    foo->bar is wrong.
    Fix foo().
    
    More description.
    
    Signed-off-by: Some foo-bar áš <foo@bar.com>
    Reviewed: Some foo-bar <foo@bar.com>
    Link: http://lkml.kernel.org/r/123123123123-123-1-git-send-email-foo@bar.com

diff --git a/kernel/time/tick-sched.c b/kernel/time/tick-sched.c
index 74e0388cc88d..fc6f740d0277 100644
--- a/kernel/time/tick-sched.c
+++ b/kernel/time/tick-sched.c
@@ -725,6 +725,11 @@ static ktime_t tick_nohz_stop_sched_tick(struct tick_sched *ts,
 		 */
 		if (delta == 0) {
 			tick_nohz_restart(ts, now);
+			/*
+			 * Make sure next tick stop doesn't get fooled by past
+			 * clock deadline
+			 */
+			ts->next_tick = 0;
 			goto out;
 		}
 	}
`,
		title: "net/tcp: fix foo()",
		diff: `diff --git a/kernel/time/tick-sched.c b/kernel/time/tick-sched.c
index 74e0388cc88d..fc6f740d0277 100644
--- a/kernel/time/tick-sched.c
+++ b/kernel/time/tick-sched.c
@@ -725,6 +725,11 @@ static ktime_t tick_nohz_stop_sched_tick(struct tick_sched *ts,
 		 */
 		if (delta == 0) {
 			tick_nohz_restart(ts, now);
+			/*
+			 * Make sure next tick stop doesn't get fooled by past
+			 * clock deadline
+			 */
+			ts->next_tick = 0;
 			goto out;
 		}
 	}
`,
	},

	{
		text: `
fix looking up invalid subclass: 4294967295

diff --git a/net/irda/irqueue.c b/net/irda/irqueue.c
index acbe61c..160dc89 100644
--- a/net/irda/irqueue.c
+++ b/net/irda/irqueue.c
@@ -383,9 +383,6 @@ EXPORT_SYMBOL(hashbin_new);
  *    for deallocating this structure if it's complex. If not the user can
  *    just supply kfree, which should take care of the job.
  */
-#ifdef CONFIG_LOCKDEP
-static int hashbin_lock_depth = 0;
-#endif
 int hashbin_delete( hashbin_t* hashbin, FREE_FUNC free_func)
 {
 	irda_queue_t* queue;
`,
		title: "fix looking up invalid subclass: 4294967295",
		diff: `diff --git a/net/irda/irqueue.c b/net/irda/irqueue.c
index acbe61c..160dc89 100644
--- a/net/irda/irqueue.c
+++ b/net/irda/irqueue.c
@@ -383,9 +383,6 @@ EXPORT_SYMBOL(hashbin_new);
  *    for deallocating this structure if it's complex. If not the user can
  *    just supply kfree, which should take care of the job.
  */
-#ifdef CONFIG_LOCKDEP
-static int hashbin_lock_depth = 0;
-#endif
 int hashbin_delete( hashbin_t* hashbin, FREE_FUNC free_func)
 {
 	irda_queue_t* queue;
`,
	},

	{
		text: `net: fix looking up invalid subclass: 4294967295
diff --git a/net/irda/irqueue.c b/net/irda/irqueue.c
index acbe61c..160dc89 100644
--- a/net/irda/irqueue.c
+++ b/net/irda/irqueue.c
@@ -383,9 +383,6 @@ EXPORT_SYMBOL(hashbin_new);
  *    for deallocating this structure if it's complex. If not the user can
  *    just supply kfree, which should take care of the job.
  */
-#ifdef CONFIG_LOCKDEP
-static int hashbin_lock_depth = 0;
-#endif
 int hashbin_delete( hashbin_t* hashbin, FREE_FUNC free_func)`,
		title: "net: fix looking up invalid subclass: 4294967295",
		diff: `diff --git a/net/irda/irqueue.c b/net/irda/irqueue.c
index acbe61c..160dc89 100644
--- a/net/irda/irqueue.c
+++ b/net/irda/irqueue.c
@@ -383,9 +383,6 @@ EXPORT_SYMBOL(hashbin_new);
  *    for deallocating this structure if it's complex. If not the user can
  *    just supply kfree, which should take care of the job.
  */
-#ifdef CONFIG_LOCKDEP
-static int hashbin_lock_depth = 0;
-#endif
 int hashbin_delete( hashbin_t* hashbin, FREE_FUNC free_func)
`,
	},

	{
		text: `
Delivered-To: foo@bar.com
Date: Tue, 31 Jan 2017 15:24:03 +0100 (CET)
To: Foo Bar <foo@bar.com>
Subject: [PATCH v2] timerfd: Protect the might cancel mechanism proper
MIME-Version: 1.0
Content-Type: text/plain; charset=US-ASCII

The handling of the might_cancel queueing is not properly protected, so
parallel operations on the file descriptor can race with each other and
lead to list corruptions or use after free.

Protect the context for these operations with a separate lock.

Reported-by: Foo Bar <foo@bar.com>
Signed-off-by: Foo Bar <foo@bar.com>
---
 fs/timerfd.c |   17 ++++++++++++++---
 1 file changed, 14 insertions(+), 3 deletions(-)

--- a/fs/timerfd.c
+++ b/fs/timerfd.c
@@ -40,6 +40,7 @@ struct timerfd_ctx {
 	short unsigned settime_flags;	/* to show in fdinfo */
 	struct rcu_head rcu;
 	struct list_head clist;
+	spinlock_t cancel_lock;
 	bool might_cancel;
 };
`,
		title: "timerfd: Protect the might cancel mechanism proper",
		diff: `--- a/fs/timerfd.c
+++ b/fs/timerfd.c
@@ -40,6 +40,7 @@ struct timerfd_ctx {
 	short unsigned settime_flags;	/* to show in fdinfo */
 	struct rcu_head rcu;
 	struct list_head clist;
+	spinlock_t cancel_lock;
 	bool might_cancel;
 };
`,
	},

	{
		text: `crypto/sha512-mb: Correct initialization value for lane lens
diff --git a/arch/x86/crypto/sha512-mb/sha512_mb_mgr_init_avx2.c b/arch/x86/crypto/sha512-mb/sha512_mb_mgr_init_avx2.c
index 36870b2..5484d77 100644
--- a/arch/x86/crypto/sha512-mb/sha512_mb_mgr_init_avx2.c
+++ b/arch/x86/crypto/sha512-mb/sha512_mb_mgr_init_avx2.c
@@ -57,10 +57,10 @@ void sha512_mb_mgr_init_avx2(struct sha512_mb_mgr *state)
 {
 	unsigned int j;
 
-	state->lens[0] = 0;
-	state->lens[1] = 1;
-	state->lens[2] = 2;
-	state->lens[3] = 3;
+	state->lens[0] = 0xFFFFFFFF00000000;
+	state->lens[1] = 0xFFFFFFFF00000001;
+	state->lens[2] = 0xFFFFFFFF00000002;
+	state->lens[3] = 0xFFFFFFFF00000003;
 	state->unused_lanes = 0xFF03020100;
 	for (j = 0; j < 4; j++)
 		state->ldata[j].job_in_lane = NULL;
-- 
2.5.5`,
		title: "crypto/sha512-mb: Correct initialization value for lane lens",
		diff: `diff --git a/arch/x86/crypto/sha512-mb/sha512_mb_mgr_init_avx2.c ` +
			`b/arch/x86/crypto/sha512-mb/sha512_mb_mgr_init_avx2.c
index 36870b2..5484d77 100644
--- a/arch/x86/crypto/sha512-mb/sha512_mb_mgr_init_avx2.c
+++ b/arch/x86/crypto/sha512-mb/sha512_mb_mgr_init_avx2.c
@@ -57,10 +57,10 @@ void sha512_mb_mgr_init_avx2(struct sha512_mb_mgr *state)
 {
 	unsigned int j;
 
-	state->lens[0] = 0;
-	state->lens[1] = 1;
-	state->lens[2] = 2;
-	state->lens[3] = 3;
+	state->lens[0] = 0xFFFFFFFF00000000;
+	state->lens[1] = 0xFFFFFFFF00000001;
+	state->lens[2] = 0xFFFFFFFF00000002;
+	state->lens[3] = 0xFFFFFFFF00000003;
 	state->unused_lanes = 0xFF03020100;
 	for (j = 0; j < 4; j++)
 		state->ldata[j].job_in_lane = NULL;
`,
	},

	{
		text: `
Subject: [Patch net] kcm: fix a null pointer dereference in kcm_sendmsg()

--- a/fs/timerfd.c
+++ b/fs/timerfd.c
@@ -40,6 +40,7 @@ struct timerfd_ctx {
 	short unsigned settime_flags;	/* to show in fdinfo */
 	struct rcu_head rcu;
 	struct list_head clist;
+	spinlock_t cancel_lock;
 	bool might_cancel;
 };

On Fri, Nov 17, 2017 at 3:46 PM, syzbot wrote:
`,
		title: "kcm: fix a null pointer dereference in kcm_sendmsg()",
		diff: `--- a/fs/timerfd.c
+++ b/fs/timerfd.c
@@ -40,6 +40,7 @@ struct timerfd_ctx {
 	short unsigned settime_flags;	/* to show in fdinfo */
 	struct rcu_head rcu;
 	struct list_head clist;
+	spinlock_t cancel_lock;
 	bool might_cancel;
 };
`,
	},

	{
		text: `
Subject: Re: [PATCH v3] net/irda: fix lockdep annotation

--- a/fs/timerfd.c
+++ b/fs/timerfd.c
@@ -40,6 +40,7 @@ struct timerfd_ctx {
 	short unsigned settime_flags;	/* to show in fdinfo */
 	struct rcu_head rcu;
 	struct list_head clist;
+	spinlock_t cancel_lock;
 	bool might_cancel;
 };
> Does this help?
`,
		title: "net/irda: fix lockdep annotation",
		diff: `--- a/fs/timerfd.c
+++ b/fs/timerfd.c
@@ -40,6 +40,7 @@ struct timerfd_ctx {
 	short unsigned settime_flags;	/* to show in fdinfo */
 	struct rcu_head rcu;
 	struct list_head clist;
+	spinlock_t cancel_lock;
 	bool might_cancel;
 };
`,
	},

	{
		text: `syz-dash: first version of dashboard app
diff --git a/syz-dash/api.go b/syz-dash/api.go
new file mode 100644
index 0000000..a1a0499
--- /dev/null
+++ b/syz-dash/api.go
@@ -0,0 +1,444 @@
+package dash
`,
		title: "syz-dash: first version of dashboard app",
		diff: `diff --git a/syz-dash/api.go b/syz-dash/api.go
new file mode 100644
index 0000000..a1a0499
--- /dev/null
+++ b/syz-dash/api.go
@@ -0,0 +1,444 @@
+package dash
`,
	},
	{
		text: `Subject: multi-file patch

diff --git a/init/main.c b/init/main.c
index 0ee9c6866ada..ed01296f7b23 100644
--- a/init/main.c
+++ b/init/main.c
@@ -706,6 +706,8 @@ asmlinkage __visible void __init start_kernel(void)
                efi_free_boot_services();
        }
 
+       BUG();
+
        /* Do the rest non-__init'ed, we're now alive */
        rest_init();
 }
diff --git a/mm/kasan/kasan.c b/mm/kasan/kasan.c
index 6f319fb81718..76a8d5aeed4b 100644
--- a/mm/kasan/kasan.c
+++ b/mm/kasan/kasan.c
@@ -42,7 +42,7 @@
 
 void kasan_enable_current(void)
 {
-       current->kasan_depth++;
+       current->kasan_depth--;
 }
 
 void kasan_disable_current(void)

> Does this help?
`,
		title: "multi-file patch",
		diff: `diff --git a/init/main.c b/init/main.c
index 0ee9c6866ada..ed01296f7b23 100644
--- a/init/main.c
+++ b/init/main.c
@@ -706,6 +706,8 @@ asmlinkage __visible void __init start_kernel(void)
                efi_free_boot_services();
        }
 
+       BUG();
+
        /* Do the rest non-__init'ed, we're now alive */
        rest_init();
 }
diff --git a/mm/kasan/kasan.c b/mm/kasan/kasan.c
index 6f319fb81718..76a8d5aeed4b 100644
--- a/mm/kasan/kasan.c
+++ b/mm/kasan/kasan.c
@@ -42,7 +42,7 @@
 
 void kasan_enable_current(void)
 {
-       current->kasan_depth++;
+       current->kasan_depth--;
 }
 
 void kasan_disable_current(void)
`,
	},
	{
		text: `Subject: Re: WARNING in usb_submit_urb (4)

#syz test: git://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git v5.1-rc3

Index: usb-devel/drivers/usb/core/driver.c
===================================================================
--- usb-devel.orig/drivers/usb/core/driver.c
+++ usb-devel/drivers/usb/core/driver.c
@@ -34,6 +34,9 @@
 
 #include "usb.h"
 
+#undef dev_vdbg
+#define dev_vdbg dev_info
+
 
 /*
  * Adds a new dynamic USBdevice ID to this driver,
Index: usb-devel/drivers/usb/core/hub.c
===================================================================
--- usb-devel.orig/drivers/usb/core/hub.c
+++ usb-devel/drivers/usb/core/hub.c
@@ -36,6 +36,10 @@
 #include "hub.h"
 
+#undef dev_dbg
+#define dev_dbg dev_info
+
+
 #define USB_VENDOR_GENESYS_LOGIC		0x05e3
 #define HUB_QUIRK_CHECK_PORT_AUTOSUSPEND	0x01
 
@@ -1016,6 +1020,8 @@ static void hub_activate(struct usb_hub
 	bool need_debounce_delay = false;
 	unsigned delay;
 
+	dev_info(hub->intfdev, "%s type %d\n", __func__, type);
+
 	/* Continue a partial initialization */
 	if (type == HUB_INIT2 || type == HUB_INIT3) {
 		device_lock(&hdev->dev);
@@ -1254,6 +1260,7 @@ static void hub_activate(struct usb_hub
  init3:
 	hub->quiescing = 0;
 
+	dev_info(hub->intfdev, "Submitting status URB\n");
 	status = usb_submit_urb(hub->urb, GFP_NOIO);
 	if (status < 0)
 		dev_err(hub->intfdev, "activate --> %d\n", status);
`,
		title: "Re: WARNING in usb_submit_urb (4)",
		diff: `Index: usb-devel/drivers/usb/core/driver.c
===================================================================
--- usb-devel.orig/drivers/usb/core/driver.c
+++ usb-devel/drivers/usb/core/driver.c
@@ -34,6 +34,9 @@
 
 #include "usb.h"
 
+#undef dev_vdbg
+#define dev_vdbg dev_info
+
 
 /*
  * Adds a new dynamic USBdevice ID to this driver,
Index: usb-devel/drivers/usb/core/hub.c
===================================================================
--- usb-devel.orig/drivers/usb/core/hub.c
+++ usb-devel/drivers/usb/core/hub.c
@@ -36,6 +36,10 @@
 #include "hub.h"
 
+#undef dev_dbg
+#define dev_dbg dev_info
+
+
 #define USB_VENDOR_GENESYS_LOGIC		0x05e3
 #define HUB_QUIRK_CHECK_PORT_AUTOSUSPEND	0x01
 
@@ -1016,6 +1020,8 @@ static void hub_activate(struct usb_hub
 	bool need_debounce_delay = false;
 	unsigned delay;
 
+	dev_info(hub->intfdev, "%s type %d\n", __func__, type);
+
 	/* Continue a partial initialization */
 	if (type == HUB_INIT2 || type == HUB_INIT3) {
 		device_lock(&hdev->dev);
@@ -1254,6 +1260,7 @@ static void hub_activate(struct usb_hub
  init3:
 	hub->quiescing = 0;
 
+	dev_info(hub->intfdev, "Submitting status URB\n");
 	status = usb_submit_urb(hub->urb, GFP_NOIO);
 	if (status < 0)
 		dev_err(hub->intfdev, "activate --> %d\n", status);
`,
	},
	{
		text: `Some
Text
Without
Any
Diff
`,
		diff:  "",
		title: "test empty patch",
	},
	{
		text: `Subject: [PATCH] drivers/foo: fix the file endings

diff --git a/drivers/foo/Kconfig b/drivers/foo/Kconfig
index 0a207c0..cbd9ed2 100644
--- a/drivers/foo/Kconfig
+++ b/drivers/foo/Kconfig
@@ -1,2 +1,2 @@
 config FOO
-	bool
\ No newline at end of file
+	tristate
\ No newline at end of file
diff --git a/drivers/foo/Makefile b/drivers/foo/Makefile
index 422c2b7..de98044 100644
--- a/drivers/foo/Makefile
+++ b/drivers/foo/Makefile
@@ -1 +1 @@
-obj-y += foo.o
\ No newline at end of file
+obj-$(CONFIG_FOO) += foo.o
-- 
2.43.0
`,
		title: "no newline at end of file",
		diff: `diff --git a/drivers/foo/Kconfig b/drivers/foo/Kconfig
index 0a207c0..cbd9ed2 100644
--- a/drivers/foo/Kconfig
+++ b/drivers/foo/Kconfig
@@ -1,2 +1,2 @@
 config FOO
-	bool
\ No newline at end of file
+	tristate
\ No newline at end of file
diff --git a/drivers/foo/Makefile b/drivers/foo/Makefile
index 422c2b7..de98044 100644
--- a/drivers/foo/Makefile
+++ b/drivers/foo/Makefile
@@ -1 +1 @@
-obj-y += foo.o
\ No newline at end of file
+obj-$(CONFIG_FOO) += foo.o
`,
	},
	{
		text: `Subject: [PATCH] drivers/foo: reorganize the files

The new names are shorter. This patch does a
rename from foo_main.c to main.c, and a
rename from foo_a.h to b.h.

diff --git a/drivers/foo/foo_a.h b/drivers/foo/b.h
similarity index 100%
rename from drivers/foo/foo_a.h
rename to drivers/foo/b.h
diff --git a/drivers/foo/foo_main.c b/drivers/foo/main.c
old mode 100755
new mode 100644
similarity index 96%
rename from drivers/foo/foo_main.c
rename to drivers/foo/main.c
index ac9837c..7d0f6c9
--- a/drivers/foo/foo_main.c
+++ b/drivers/foo/main.c
@@ -1 +1 @@
-#include "foo_b.h"
+#include "b.h"
diff --git a/drivers/foo/old.c b/drivers/foo/old.c
deleted file mode 100644
index 7898192..0000000
--- a/drivers/foo/old.c
+++ /dev/null
@@ -1 +0,0 @@
-int old;
diff --git a/drivers/foo/new.c b/drivers/foo/new.c
dissimilarity index 90%
index 7898192..6178079 100644
--- a/drivers/foo/new.c
+++ b/drivers/foo/new.c
@@ -1 +1 @@
-int a;
+int b;
-- 
2.43.0
`,
		title: "git extended headers",
		diff: `diff --git a/drivers/foo/foo_a.h b/drivers/foo/b.h
similarity index 100%
rename from drivers/foo/foo_a.h
rename to drivers/foo/b.h
diff --git a/drivers/foo/foo_main.c b/drivers/foo/main.c
old mode 100755
new mode 100644
similarity index 96%
rename from drivers/foo/foo_main.c
rename to drivers/foo/main.c
index ac9837c..7d0f6c9
--- a/drivers/foo/foo_main.c
+++ b/drivers/foo/main.c
@@ -1 +1 @@
-#include "foo_b.h"
+#include "b.h"
diff --git a/drivers/foo/old.c b/drivers/foo/old.c
deleted file mode 100644
index 7898192..0000000
--- a/drivers/foo/old.c
+++ /dev/null
@@ -1 +0,0 @@
-int old;
diff --git a/drivers/foo/new.c b/drivers/foo/new.c
dissimilarity index 90%
index 7898192..6178079 100644
--- a/drivers/foo/new.c
+++ b/drivers/foo/new.c
@@ -1 +1 @@
-int a;
+int b;
`,
	},
}

func TestFormatPatch(t *testing.T) {
	type Test struct {
		description string
		diff        string
		baseCommit  string
		fixes       ai.FixesTag
		tools       []string
		authors     []string
		recipients  []ai.Recipient
		links       []string
		reportedBy  []string
		suggestedBy []string
		reviewedBy  []string
		ackedBy     []string
		testedBy    []string
		want        string
	}
	tests := []Test{
		{
			description: `mm: fix something

Something was broken. This fixes it.

`,
			diff: `diff --git a/mm/slub.c b/mm/slub.c
`,
			baseCommit: "f5e343a447510a663fbf6215584a9bf8e03bfd5c",
			fixes: ai.FixesTag{
				Hash:  "9320daf2018f12345678",
				Title: "some old bug",
			},
			authors: []string{"syzbot@kernel.org"},
			recipients: []ai.Recipient{
				{Name: "Foo Bar", Email: "foobar@test.com", To: true},
				{Email: "linux-kernel@vger.kernel.org"},
			},
			links: []string{
				"https://syzkaller.appspot.com/bug?id=123",
				"https://syzkaller.appspot.com/syzbot/ai?job_id=456",
			},
			reportedBy:  []string{"syzbot+12345@testapp.appspotmail.com"},
			suggestedBy: []string{"Suggester <suggester@syzbot.org>"},
			reviewedBy:  []string{"Alice <alice@test.com>", "Bob <bob@test.com>"},
			ackedBy:     []string{"Charlie <charley@test.com>"},
			testedBy:    []string{"Dave <dave@test.com>"},
			want: `mm: fix something

Something was broken. This fixes it.

Fixes: 9320daf2018f ("some old bug")
Assisted-by: syzbot
Reviewed-by: Alice <alice@test.com>
Reviewed-by: Bob <bob@test.com>
Acked-by: Charlie <charley@test.com>
Tested-by: Dave <dave@test.com>
Reported-by: syzbot+12345@testapp.appspotmail.com
Suggested-by: Suggester <suggester@syzbot.org>
Link: https://syzkaller.appspot.com/bug?id=123
Link: https://syzkaller.appspot.com/syzbot/ai?job_id=456
Signed-off-by: syzbot@kernel.org
To: "Foo Bar" <foobar@test.com>
Cc: <linux-kernel@vger.kernel.org>

diff --git a/mm/slub.c b/mm/slub.c

base-commit: f5e343a447510a663fbf6215584a9bf8e03bfd5c
`,
		},
		{
			description: `mm: fix something

Something was broken. This fixes it.

`,
			diff: `diff --git a/mm/slub.c b/mm/slub.c
`,
			baseCommit: "f5e343a447510a663fbf6215584a9bf8e03bfd5c",
			authors:    []string{"syzbot@kernel.org"},
			recipients: []ai.Recipient{
				{Name: "Foo Bar", Email: "foobar@test.com", To: true},
				{Email: "linux-kernel@vger.kernel.org"},
			},
			want: `mm: fix something

Something was broken. This fixes it.

Assisted-by: syzbot
Signed-off-by: syzbot@kernel.org
To: "Foo Bar" <foobar@test.com>
Cc: <linux-kernel@vger.kernel.org>

diff --git a/mm/slub.c b/mm/slub.c

base-commit: f5e343a447510a663fbf6215584a9bf8e03bfd5c
`,
		},

		{
			description: `mm: fix something

Something was broken. This fixes it.

`,
			diff: `diff --git a/mm/slub.c b/mm/slub.c
`,
			baseCommit: "f5e343a447510a663fbf6215584a9bf8e03bfd5c",
			tools:      []string{"gemini-3-flash-preview", "gemini-3.1-pro-preview"},
			authors:    []string{"syzbot@kernel.org", `"Kernel Dev" <dev@kernel.org>`},
			recipients: []ai.Recipient{
				{Name: "Foo Bar", Email: "foobar@test.com", To: true},
			},
			want: `mm: fix something

Something was broken. This fixes it.

Assisted-by: Gemini:gemini-3.1-pro-preview Gemini:gemini-3-flash-preview syzbot
Signed-off-by: syzbot@kernel.org
Signed-off-by: "Kernel Dev" <dev@kernel.org>
To: "Foo Bar" <foobar@test.com>

diff --git a/mm/slub.c b/mm/slub.c

base-commit: f5e343a447510a663fbf6215584a9bf8e03bfd5c
`,
		},
	}
	for i, test := range tests {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			got := FormatPatch(test.description, test.diff, PatchTemplateData{
				BaseCommit:  test.baseCommit,
				Fixes:       test.fixes,
				Tools:       test.tools,
				Authors:     test.authors,
				Recipients:  test.recipients,
				Links:       test.links,
				ReportedBy:  test.reportedBy,
				SuggestedBy: test.suggestedBy,
				ReviewedBy:  test.reviewedBy,
				AckedBy:     test.ackedBy,
				TestedBy:    test.testedBy,
			})
			assert.Equal(t, test.want, got)
		})
	}
}
