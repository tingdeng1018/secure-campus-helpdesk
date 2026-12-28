(() => {
    const list = document.getElementById("ticket-message-list");
    const status = document.getElementById("ticket-message-live-status");
    if (!list || !status) return;

    const endpoint = list.dataset.pollUrl;
    let lastId = Number.parseInt(list.dataset.lastId || "0", 10) || 0;
    let polling = false;
    const badge = document.getElementById("ticket-current-status");
    const priority = document.getElementById("ticket-current-priority");
    const category = document.getElementById("ticket-current-category");
    const history = document.getElementById("ticket-status-history");
    const closeForm = document.getElementById("ticket-close-form");
    const palette = {
        Submitted: ["bg-orange-500/10 text-orange-400 border-orange-500/20", "bg-orange-400"],
        "In-Progress": ["bg-blue-500/10 text-blue-400 border-blue-500/20", "bg-blue-400"],
        Resolved: ["bg-emerald-500/10 text-emerald-500 border-emerald-500/20", "bg-emerald-500"],
        Closed: ["bg-emerald-500/10 text-emerald-500 border-emerald-500/20", "bg-emerald-500"],
    };

    function updateTicket(state) {
        if (!state || !closeForm) return;

        if (badge.dataset.value !== state.status) {
            const previous = palette[badge.dataset.value];
            const next = palette[state.status];
            const dot = badge.firstElementChild;
            if (previous && next) {
                badge.classList.remove(...previous[0].split(" "));
                badge.classList.add(...next[0].split(" "));
                dot.classList.replace(previous[1], next[1]);
            }
            badge.querySelector(".ticket-status-label").textContent = state.status;
            badge.dataset.value = state.status;
        }
        priority.textContent = state.priority;
        priority.classList.toggle("text-red-500", ["High", "Critical"].includes(state.priority));
        priority.classList.toggle("text-orange-500", state.priority === "Medium");
        priority.classList.toggle("text-gray-400", state.priority === "Low");
        category.textContent = state.category;
        closeForm.hidden = state.status !== "Resolved";

        let lastHistoryId = Number(history.dataset.lastId) || 0;
        for (const change of state.history) {
            if (change.id <= lastHistoryId) continue;
            const item = document.createElement("div");
            item.className = "bg-[#111] border border-gray-800 rounded-lg px-4 py-3 text-xs text-gray-300";
            const transition = document.createElement("div");
            transition.className = "font-bold text-white";
            transition.textContent = (change.old_status || "Created") + " -> " + change.new_status;
            const timestamp = document.createElement("div");
            timestamp.className = "text-gray-500 mt-1";
            timestamp.textContent = change.created_at + (change.changed_by_username ? " by " + change.changed_by_username : "");
            item.append(transition, timestamp);
            history.querySelector(".ticket-history-empty")?.remove();
            history.append(item);
            lastHistoryId = change.id;
        }
        history.dataset.lastId = String(lastHistoryId);
    }

    function appendMessage(message) {
        const article = document.createElement("article");
        article.className = "ticket-message bg-[#111] border border-gray-800 rounded-lg px-4 py-3";
        article.dataset.messageId = String(message.id);

        const heading = document.createElement("div");
        heading.className = "flex justify-between gap-3 text-xs mb-2";
        const author = document.createElement("span");
        author.className = "font-bold text-gray-200";
        author.textContent = `${message.username || "Former user"} (${message.role || "user"})`;
        const timestamp = document.createElement("time");
        timestamp.className = "text-gray-500";
        timestamp.textContent = message.created_at || "";
        heading.append(author, timestamp);

        const body = document.createElement("p");
        body.className = "text-sm text-gray-300 whitespace-pre-wrap break-words";
        body.textContent = message.body || "";
        article.append(heading, body);
        list.querySelector(".ticket-empty")?.remove();
        list.append(article);
    }

    async function poll() {
        if (document.hidden || polling) return;
        polling = true;
        try {
            const url = new URL(endpoint, window.location.origin);
            url.searchParams.set("after_id", String(lastId));
            const response = await fetch(url, {
                credentials: "same-origin",
                cache: "no-store",
                headers: { Accept: "application/json" },
            });
            if (response.status === 403 || response.status === 404) {
                status.textContent = "Message updates unavailable; reload the ticket page.";
                return;
            }
            if (!response.ok) throw new Error("Message updates unavailable");
            const result = await response.json();
            updateTicket(result.ticket_state);
            for (const message of result.comments || []) {
                appendMessage(message);
                lastId = Math.max(lastId, Number(message.id) || 0);
            }
            list.dataset.lastId = String(lastId);
            status.textContent = "Live updates connected";
        } catch (_error) {
            status.textContent = "Live updates reconnecting…";
        } finally {
            polling = false;
        }
    }

    poll();
    window.setInterval(poll, 4000);
    document.addEventListener("visibilitychange", poll);
})();
