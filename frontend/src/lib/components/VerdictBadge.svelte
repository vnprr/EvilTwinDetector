<script lang="ts">
  import type { Verdict } from "$lib/api";
  import { Badge } from "$lib/components/ui/badge";
  import { VERDICT_LABEL } from "$lib/format";

  let { verdict }: { verdict: Verdict } = $props();

  const variant = $derived(
    verdict === "evil_twin" || verdict === "suspicious" ? "destructive" : verdict === "info" ? "secondary" : "outline",
  );
</script>

<Badge {variant}>{VERDICT_LABEL[verdict]}</Badge>
