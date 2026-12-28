const securityPalette = {
    SQLI: { fill: "#ef4444", className: "legend-sqli" },
    XSS: { fill: "#f97316", className: "legend-xss" },
    SUSPICIOUS_INPUT: { fill: "#3b82f6", className: "legend-suspicious" },
    BRUTE_FORCE: { fill: "#8b5cf6", className: "legend-brute-force" },
    DEFAULT: { fill: "#6b7280", className: "legend-default" },
};

function showChartMessage(message) {
    const output = document.getElementById("securityChartMessage");
    output.textContent = message;
    output.classList.remove("hidden");
    document.getElementById("securityChart").classList.add("hidden");
    document.getElementById("typeDonutChart").classList.add("hidden");
}

async function initSecurityCharts() {
    const chartRoot = document.getElementById("security-dashboard");
    if (!chartRoot) {
        return;
    }
    if (typeof Chart === "undefined") {
        showChartMessage("The chart library could not be loaded.");
        return;
    }

    try {
        const response = await fetch(chartRoot.dataset.eventsUrl, {
            headers: { Accept: "application/json" },
        });
        if (!response.ok) {
            throw new Error("Security chart request failed");
        }
        const rows = await response.json();
        if (!Array.isArray(rows)) {
            throw new Error("Invalid security chart response");
        }
        if (!rows.length) {
            document.getElementById("chartEventTotal").textContent = "0";
            showChartMessage("No security events were recorded in the selected date range.");
            return;
        }

        const labels = [...new Set(rows.map((row) => row.event_date))];
        const eventTypes = [...new Set(rows.map((row) => row.event_type))];
        const barDatasets = eventTypes.map((type) => ({
            label: type,
            data: labels.map((day) => {
                const match = rows.find((row) => row.event_date === day && row.event_type === type);
                return match ? match.event_count : 0;
            }),
            backgroundColor: (securityPalette[type] || securityPalette.DEFAULT).fill,
            borderRadius: 4,
            barThickness: 12,
        }));

        new Chart(document.getElementById("securityChart"), {
            type: "bar",
            data: { labels, datasets: barDatasets },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { display: false }, ticks: { color: "#4b5563", font: { size: 10, weight: "bold" } } },
                    y: { border: { dash: [4, 4] }, grid: { color: "#222" }, ticks: { color: "#4b5563", font: { size: 10 } } },
                },
            },
        });

        const typeCounts = eventTypes.map((type) =>
            rows.filter((row) => row.event_type === type).reduce((total, row) => total + row.event_count, 0)
        );
        document.getElementById("chartEventTotal").textContent = String(
            typeCounts.reduce((sum, value) => sum + value, 0)
        );
        new Chart(document.getElementById("typeDonutChart"), {
            type: "doughnut",
            data: {
                labels: eventTypes,
                datasets: [{
                    data: typeCounts,
                    backgroundColor: eventTypes.map((type) => (securityPalette[type] || securityPalette.DEFAULT).fill),
                    borderWidth: 0,
                    cutout: "85%",
                }],
            },
            options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } } },
        });

        const legend = document.getElementById("chartLegend");
        const total = typeCounts.reduce((sum, value) => sum + value, 0);
        legend.replaceChildren();
        eventTypes.forEach((type, index) => {
            const item = document.createElement("div");
            item.className = "flex justify-between items-center text-[10px] font-bold";
            const label = document.createElement("span");
            label.className = "flex items-center gap-2 text-gray-500 uppercase tracking-widest";
            const dot = document.createElement("span");
            dot.className = `legend-dot ${(securityPalette[type] || securityPalette.DEFAULT).className}`;
            const name = document.createElement("span");
            name.textContent = type;
            label.append(dot, name);
            const percentage = document.createElement("span");
            percentage.className = "text-white";
            percentage.textContent = `${total ? Math.round((typeCounts[index] / total) * 100) : 0}%`;
            item.append(label, percentage);
            legend.appendChild(item);
        });
    } catch (_error) {
        showChartMessage("Security analytics could not be loaded. Refresh the page to try again.");
    }
}

document.addEventListener("DOMContentLoaded", initSecurityCharts);
