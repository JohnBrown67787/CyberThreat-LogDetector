document.addEventListener("DOMContentLoaded", () => {
  const threatBody = document.getElementById("threat-body");
  const refreshBtn = document.getElementById("refresh-btn");

  async function fetchThreats() {
    try {
      // Add a small delay for aesthetic effect if needed,
      // but usually fetching JSON is fast.
      const response = await fetch("flagged_IPs.json");

      if (!response.ok) {
        if (response.status === 404) {
          throw new Error("Data file not found. Run the Python script first.");
        }
        throw new Error("Network response was not ok");
      }

      const data = await response.json();
      renderTable(data);
    } catch (error) {
      console.error("Error fetching data:", error);
      renderError(error.message);
    }
  }

  function renderTable(data) {
    if (data.length === 0) {
      threatBody.innerHTML = `
                <tr>
                    <td colspan="4" style="text-align: center; padding: 3rem; color: #a0a0a0;">
                        No suspicious activity detected in the current logs.
                    </td>
                </tr>
            `;
      return;
    }

    threatBody.innerHTML = data
      .map(
        (item) => `
            <tr>
                <td><span class="ip-text">${item.ip}</span></td>
                <td><span class="count-badge">${item.failed_attempts}</span></td>
                <td><span class="timestamp">${item.last_seen}</span></td>
                <td><span class="rule-tag">${item.rule_triggered}</span></td>
            </tr>
        `
      )
      .join("");
  }

  function renderError(message) {
    threatBody.innerHTML = `
            <tr>
                <td colspan="4" style="text-align: center; padding: 3rem; color: #ff3e3e; font-weight: 500;">
                    ⚠️ Error: ${message}
                </td>
            </tr>
        `;
  }

  refreshBtn.addEventListener("click", () => {
    threatBody.innerHTML = `
            <tr class="loading">
                <td colspan="4">Updating threat database...</td>
            </tr>
        `;
    fetchThreats();
  });

  // Initial fetch
  fetchThreats();
});
