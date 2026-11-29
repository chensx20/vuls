package pkg

import (
	"testing"

	trivydbTypes "github.com/aquasecurity/trivy-db/pkg/types"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	trivyTypes "github.com/aquasecurity/trivy/pkg/types"

	"github.com/future-architect/vuls/models"
)

func TestConvertAggregatesContentBySource(t *testing.T) {
	results := trivyTypes.Results{{
		Type: ftypes.Debian,
		Vulnerabilities: []trivyTypes.DetectedVulnerability{
			{
				Vulnerability: trivydbTypes.Vulnerability{
					VendorSeverity: trivydbTypes.VendorSeverity{"debian": trivydbTypes.SeverityLow},
					CVSS:           trivydbTypes.VendorCVSS{"nvd": {V3Score: 7.5, V3Vector: "vector-high"}},
				},
				VulnerabilityID:  "CVE-2024-0001",
				PkgName:          "openssl",
				InstalledVersion: "3.0",
				FixedVersion:     "3.1",
			},
			{
				Vulnerability: trivydbTypes.Vulnerability{
					VendorSeverity: trivydbTypes.VendorSeverity{"debian": trivydbTypes.SeverityMedium},
					CVSS:           trivydbTypes.VendorCVSS{"nvd": {V3Score: 9.8, V3Vector: "vector-critical"}},
				},
				VulnerabilityID:  "CVE-2024-0001",
				PkgName:          "openssl",
				InstalledVersion: "3.0",
				FixedVersion:     "3.1",
			},
		},
	}}

	result, err := Convert(results)
	if err != nil {
		t.Fatal(err)
	}

	contents := result.ScannedCves["CVE-2024-0001"].CveContents
	if len(contents[models.CveContentType("trivy:debian")]) != 1 {
		t.Fatalf("expected one Debian content, got %d", len(contents[models.CveContentType("trivy:debian")]))
	}
	if got := contents[models.CveContentType("trivy:debian")][0].Cvss3Severity; got != "LOW|MEDIUM" {
		t.Fatalf("expected LOW|MEDIUM, got %q", got)
	}
	nvdContent := contents[models.CveContentType("trivy:nvd")][0]
	if nvdContent.Cvss3Score != 9.8 || nvdContent.Cvss3Vector != "vector-critical" {
		t.Fatalf("expected highest CVSS score/vector pair, got %v/%q", nvdContent.Cvss3Score, nvdContent.Cvss3Vector)
	}
	affectedPackages := result.ScannedCves["CVE-2024-0001"].AffectedPackages
	if len(affectedPackages) != 2 || affectedPackages[0].Name != "openssl" || affectedPackages[0].FixedIn != "3.1" {
		t.Fatalf("package fix metadata was not retained: %#v", affectedPackages)
	}
}

func TestMergeCvssPreservesVectorWithLowerScore(t *testing.T) {
	score, vector := mergeCvss(7.5, "CVSS:3.1/current", 9.8, "")
	if score != 7.5 || vector != "CVSS:3.1/current" {
		t.Fatalf("expected valid CVSS pair to be preserved, got %v/%q", score, vector)
	}
}

func TestMergeTrivySeverityIsDeterministic(t *testing.T) {
	contentType := models.CveContentType("trivy:nvd")
	for _, values := range [][2]string{{"MEDIUM", "MODERATE"}, {"MODERATE", "MEDIUM"}} {
		if got := mergeTrivySeverity(contentType, values[0], values[1]); got != "MEDIUM" {
			t.Fatalf("mergeTrivySeverity(%q, %q) = %q, want MEDIUM", values[0], values[1], got)
		}
	}
}
