package doccheck

import (
	"fmt"
	"strings"
	"testing"
)

func validateTerraformWorkflow(text string) error {
	for _, want := range []string{
		"terraform init -backend=false -input=false -lockfile=readonly",
		"terraform version",
		"terraform providers",
		"terraform plan -input=false -refresh=false -no-color",
		"access_key                  = \"ci-placeholder-access-key\"",
		"secret_key                  = \"ci-placeholder-secret-key\"",
		"skip_credentials_validation = true",
		"skip_requesting_account_id  = true",
		"skip_metadata_api_check     = true",
		"skip_region_validation      = true",
		"AWS_ACCESS_KEY_ID: \"\"",
		"AWS_SECRET_ACCESS_KEY: \"\"",
		"AWS_SESSION_TOKEN: \"\"",
		"AWS_PROFILE: \"\"",
		"AWS_WEB_IDENTITY_TOKEN_FILE: \"\"",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: \"\"",
		"AWS_CONTAINER_CREDENTIALS_FULL_URI: \"\"",
		"AWS_EC2_METADATA_DISABLED: \"true\"",
		"AWS_SHARED_CREDENTIALS_FILE: /dev/null",
		"AWS_CONFIG_FILE: /dev/null",
		"trap cleanup EXIT",
		"unsupported_ci_argument = true",
		"terraform validate -no-color",
		"if [ \"$status\" -eq 0 ]; then",
		"An argument named \"unsupported_ci_argument\" is not expected here.",
	} {
		if !strings.Contains(text, want) {
			return fmt.Errorf("terraform workflow is missing %q", want)
		}
	}
	if strings.Contains(text, "terraform plan -lockfile") || strings.Contains(text, "terraform plan -input=false -lockfile") {
		return fmt.Errorf("terraform plan does not support -lockfile; enforce the lock on init")
	}
	return nil
}

func TestTerraformProviderPinnedWithLockfile(t *testing.T) {
	mainTF := readRepoFile(t, "terraform", "aws", "main.tf")
	if !strings.Contains(mainTF, `version = "= 5.100.0"`) {
		t.Error("terraform/aws/main.tf must pin hashicorp/aws exactly to 5.100.0")
	}
	if strings.Contains(mainTF, `"~> 5.80"`) {
		t.Error("terraform/aws/main.tf still has the floating ~> 5.80 provider constraint")
	}

	lock := readRepoFile(t, "terraform", "aws", ".terraform.lock.hcl")
	for _, want := range []string{
		`provider "registry.terraform.io/hashicorp/aws"`,
		`version     = "5.100.0"`,
		`constraints = "5.100.0"`,
		`"h1:`,
	} {
		if !strings.Contains(lock, want) {
			t.Errorf("terraform/aws/.terraform.lock.hcl is missing %q", want)
		}
	}

	variables := readRepoFile(t, "terraform", "aws", "variables.tf")
	if !strings.Contains(variables, `default     = "soroauth-verify"`) {
		t.Error("terraform/aws/variables.tf must default name_prefix to a value within the 20-character AWS limit")
	}
	readme := readRepoFile(t, "terraform", "aws", "README.md")
	if !strings.Contains(readme, "`soroauth-verify`") {
		t.Error("terraform/aws/README.md must document the valid name_prefix default")
	}
	if strings.Contains(readme, "soroauth-verification") {
		t.Error("terraform/aws/README.md still documents the invalid name_prefix default")
	}
}

func TestTerraformWorkflowRunsOfflinePlanAndNegativeControl(t *testing.T) {
	workflow := readRepoFile(t, ".github", "workflows", "terraform.yml")
	if err := validateTerraformWorkflow(workflow); err != nil {
		t.Fatal(err)
	}
}

func TestTerraformWorkflowValidationRejectsMissingGuards(t *testing.T) {
	workflow := readRepoFile(t, ".github", "workflows", "terraform.yml")
	tests := []struct {
		name string
		old  string
		new  string
	}{
		{
			name: "mutable init",
			old:  "terraform init -backend=false -input=false -lockfile=readonly",
			new:  "terraform init -backend=false -input=false",
		},
		{
			name: "floating plan lockfile flag",
			old:  "terraform plan -input=false -refresh=false -no-color",
			new:  "terraform plan -input=false -lockfile=readonly -refresh=false -no-color",
		},
		{
			name: "ambient access key",
			old:  "AWS_ACCESS_KEY_ID: \"\"",
			new:  "AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}",
		},
		{
			name: "missing placeholder credentials",
			old:  "access_key                  = \"ci-placeholder-access-key\"",
			new:  "",
		},
		{
			name: "missing negative control",
			old:  "unsupported_ci_argument = true",
			new:  "cidr_block = \"10.0.0.0/16\"",
		},
		{
			name: "negative control not enforced",
			old:  "if [ \"$status\" -eq 0 ]; then",
			new:  "if false; then",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mutated := strings.Replace(workflow, tc.old, tc.new, 1)
			if mutated == workflow {
				t.Fatalf("test mutation %q did not match the workflow", tc.old)
			}
			if err := validateTerraformWorkflow(mutated); err == nil {
				t.Fatal("expected the unsafe workflow mutation to be rejected")
			}
		})
	}
}
