from django.shortcuts import render
from django.http import FileResponse
from .utils import predict_intrusion, get_lime_explanation
from .live_utils import capture_and_convert


# ===============================
# Home Page – Upload + Results
# ===============================

def home(request):

    if request.method == "POST":

        # Live capture button pressed
        if request.POST.get("mode") == "live":

            csv_file = capture_and_convert()

            (
                output_file,
                total,
                attacks,
                normals,
                attack_percent,
                preview
            ) = predict_intrusion(csv_file)

        # CSV upload pressed
        else:

            uploaded_file = request.FILES.get("file")

            (
                output_file,
                total,
                attacks,
                normals,
                attack_percent,
                preview
            ) = predict_intrusion(uploaded_file)

        preview_html = preview.to_html(
            escape=False,
            classes="table table-striped table-bordered",
            index=False
        )

        critical_found = "Critical" in preview.to_string()

        return render(request, "index.html", {
            "total": total,
            "attacks": attacks,
            "normals": normals,
            "attack_percent": attack_percent,
            "preview": preview_html,
            "critical_found": critical_found,
            "download": True
        })

    return render(request, "index.html", {})


# ===============================
# LIME Explanation Page
# ===============================

def explain(request, row_id):

    explanation = get_lime_explanation(int(row_id))

    return render(request, "explain.html", {
        "explanation": explanation
    })


# ===============================
# Download CSV
# ===============================

def download(request):
    return FileResponse(open("output.csv", "rb"), as_attachment=True)