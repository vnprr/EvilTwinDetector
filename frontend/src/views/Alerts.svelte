<script lang="ts">
  import type { Alert } from "$lib/api";
  import VerdictBadge from "$lib/components/VerdictBadge.svelte";
  import { Badge } from "$lib/components/ui/badge";
  import * as Card from "$lib/components/ui/card";
  import { score, ssid, time } from "$lib/format";
  import { poll } from "$lib/poll.svelte";

  let { status }: { status: "open" | "resolved" } = $props();

  const alerts = poll<Alert[]>(() => `/alerts?status=${status}`);
</script>

<div class="space-y-4">
  {#if alerts.error}
    <p class="text-destructive text-sm">{alerts.error}</p>
  {:else if (alerts.data ?? []).length === 0}
    <p class="text-muted-foreground text-sm">No {status} alerts.</p>
  {/if}

  {#each alerts.data ?? [] as alert (alert.id)}
    <Card.Root>
      <Card.Header>
        <Card.Title class="flex items-center gap-2">
          <VerdictBadge verdict={alert.classification} />
          <Badge variant="outline">{alert.role === "target" ? "under attack" : "suspect"}</Badge>
          {ssid(alert.ssid)}
          <span class="text-muted-foreground font-mono text-sm font-normal">{alert.bssid}</span>
        </Card.Title>
        <Card.Description>
          Score {score(alert.score)} · first seen {time(alert.first_seen)} · last seen {time(alert.last_seen)}
        </Card.Description>
      </Card.Header>
      <Card.Content class="space-y-3 text-sm">
        <p>{alert.explanation}</p>
        <ul class="text-muted-foreground list-disc space-y-1 pl-5">
          {#each alert.evidence as evidence}
            {#each evidence.signals as signal}
              <li><span class="text-foreground">{signal.name}</span> ({signal.severity}): {signal.message}</li>
            {/each}
          {/each}
        </ul>
      </Card.Content>
    </Card.Root>
  {/each}
</div>
