(() => {
    const selector = "[data-student-ticket-live]";
    let region = document.querySelector(selector);
    if (!region) return;

    const url = new URL(window.location.href);
    url.searchParams.set("live", "1");
    let pending = false;

    async function refresh() {
        if (document.hidden || pending || region.contains(document.activeElement)) return;
        pending = true;
        try {
            const response = await fetch(url, {
                credentials: "same-origin",
                cache: "no-store",
                redirect: "error",
            });
            if (!response.ok) return;

            const page = new DOMParser().parseFromString(await response.text(), "text/html");
            const next = page.querySelector(selector);
            if (next && !region.isEqualNode(next) && !region.contains(document.activeElement)) {
                region.replaceWith(next);
                region = next;
            }
        } catch (_error) {
            // Leave the last good state visible and retry on the next poll.
        } finally {
            pending = false;
        }
    }

    window.setInterval(refresh, 4000);
    document.addEventListener("visibilitychange", refresh);
})();
