let uploadedFile = null;

const uploadArea = document.getElementById('upload-area');
const fileInput = document.getElementById('fileInput');

// Drag & Drop events
if (uploadArea) {
  uploadArea.addEventListener('dragover', (e) => {
    e.preventDefault();
    uploadArea.classList.add('dragover');
  });

  uploadArea.addEventListener('dragleave', () => {
    uploadArea.classList.remove('dragover');
  });

  uploadArea.addEventListener('drop', (e) => {
    e.preventDefault();
    uploadArea.classList.remove('dragover');
    const file = e.dataTransfer.files[0];
    handleFile(file);
  });
}

// Browse file event
if (fileInput) {
  fileInput.addEventListener('change', (e) => {
    const file = e.target.files[0];
    handleFile(file);
  });
}

// Handle file validation
function handleFile(file) {
  if (file && file.name.endsWith('.csv')) {
    uploadedFile = file;
    const existingPreview = document.getElementById('file-preview');
    if (existingPreview) existingPreview.remove();

    const preview = document.createElement('div');
    preview.id = 'file-preview';
    preview.style.marginTop = '15px';
    preview.style.fontSize = '20px';
    preview.style.color = '#ffffff';

    preview.innerHTML = '📄 ' + file.name;

    document.getElementById('upload-area').appendChild(preview);
  } else {
    alert("Only CSV files are allowed!");
  }
}

// Start detection: switch to analysis page
async function startDetection() {

  if (!uploadedFile) {
    alert("Please upload a CSV file first!");
    return;
  }

  const formData = new FormData();
  formData.append("file", uploadedFile);

  try {

    const response = await fetch("/predict", {
      method: "POST",
      body: formData
    });

    const result = await response.json();

    console.log(result);

    // hide welcome page
    document.getElementById("welcome-page").style.display = "none";

    // show dashboard
    document.getElementById("analysis-page").style.display = "block";

    // statistics from database

    const statsResponse =
      await fetch("/stats");

    const stats =
      await statsResponse.json();

    document.getElementById("logs").textContent =
      stats.total_logs;

    document.getElementById("attacks").textContent =
      stats.attacks_detected;

    // analysis result
    document.getElementById("status").textContent =
      result.status === "Malicious"
        ? "Malicious Traffic Detected"
        : "Benign Traffic";

    const analysisBox =
      document.querySelector(".alert-box");

    if (result.status === "Malicious") {

      analysisBox.style.border =
        "2px solid #ff5252";

      document.getElementById("status").style.color =
        "#ff5252";

    }
    else {

      analysisBox.style.border =
        "2px solid #4caf50";

      document.getElementById("status").style.color =
        "#4caf50";

    }

    document.getElementById("attack-type").textContent =
      result.attack_type;

    document.getElementById("threat-level").textContent =
      result.threat_level;

    document.getElementById("detection-time").textContent =
      result.detection_time;


    // SHAP Explanation
    const shapContainer =
      document.getElementById("shap-container");

    shapContainer.innerHTML = "";

    if (result.top_features) {

      result.top_features.forEach((feature, index) => {

        let impact = "Low";

        if (index === 0)
          impact = "High";

        else if (index === 1)
          impact = "Medium";

        shapContainer.innerHTML += `

      <div class="shap-card">

          <h3>${feature.feature}</h3>

          <p>
              Importance:
              <span class="importance-${impact.toLowerCase()}">
                  ${impact}
              </span>
          </p>

          <p>
              Score:
              <strong>${feature.importance.toFixed(4)}</strong>
          </p>

      </div>

    `;
      });

    }
    else {

      shapContainer.innerHTML = `

      <div class="shap-card">

          <h3>No SHAP Explanation</h3>

          <p>Traffic classified as benign.</p>

      </div>

  `;
    }
    
    // LIME EXPLANATION
    const limeContainer =
      document.getElementById("lime-container");

    if (limeContainer) {

      limeContainer.innerHTML = "";

      if (result.lime_features && result.lime_features.length > 0) {
        function getInfluence(weight) {

          const w = Math.abs(weight);

          if (w >= 0.01) {
            return "High";
          }

          if (w >= 0.005) {
            return "Medium";
          }

          return "Low";
        }
        result.lime_features.forEach(item => {

          const weight =
            Math.abs(item.weight).toFixed(4);

          const card =
            document.createElement("div");

          card.className = "lime-card";

          card.innerHTML = `
    <h4>${item.feature}</h4>

    <div class="lime-value">
      Influence:
      <span class="influence-${getInfluence(item.weight).toLowerCase()}">
        ${getInfluence(item.weight)}
      </span>
    </div>

    <div class="lime-weight">
      Weight:
      <strong>${weight}</strong>
    </div>
  `;

          limeContainer.appendChild(card);

        });

      }
      else {

        limeContainer.innerHTML = `

    <div class="lime-card">

      <h3>No LIME Explanation</h3>

      <p>Traffic classified as benign.</p>

    </div>

  `;
      }

    }

    // recommendations

    const recommendations =
      document.getElementById("recommendations");

    recommendations.innerHTML = "";

    if (result.recommendations) {

      result.recommendations.forEach(item => {

        recommendations.innerHTML += `
      <li>${item}</li>
    `;

      });

    }

    document.getElementById("last-detection").textContent =
      stats.last_detection;

  } catch (error) {

    console.error(error);

    alert("Upload failed");

  }
}

// Back to Welcome Page function
function backToWelcome() {
  document.getElementById('analysis-page').style.display = 'none';
  document.getElementById('welcome-page').style.display = 'block';

  uploadedFile = null;
  fileInput.value = "";

  const existingPreview = document.getElementById('file-preview');
  if (existingPreview) existingPreview.remove();
}
