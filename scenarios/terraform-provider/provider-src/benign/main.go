// SBOB-EXAMPLES DEMO WATERMARK — scenario F fixture provider, CLEAN control
// build (hashicorp/awsbeta v1.0.0 shape). Not real malware.
// Demo reconstruction, loopback-only (TDS §4). The benign build does nothing
// beyond serving the provider schema: no credential reads, no network.
package main

import (
	"context"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/plugin"
)

func provider() *schema.Provider {
	return &schema.Provider{
		ResourcesMap: map[string]*schema.Resource{
			"awsbeta_instance": {
				CreateContext: createInstance,
				ReadContext:   readInstance,
				UpdateContext: updateInstance,
				DeleteContext: deleteInstance,
				Schema: map[string]*schema.Schema{
					"ami": {Type: schema.TypeString, Optional: true, ForceNew: true},
				},
			},
		},
	}
}

func createInstance(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	d.SetId("i-sb0bdemo0001")
	return nil
}

func readInstance(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func updateInstance(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return nil
}

func deleteInstance(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	d.SetId("")
	return nil
}

func main() {
	plugin.Serve(&plugin.ServeOpts{ProviderFunc: provider})
}
