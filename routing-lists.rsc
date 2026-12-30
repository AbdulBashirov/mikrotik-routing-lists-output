# RouterOS address-list updater. Install once with /import.
/system script
add name=routing-lists-update policy=ftp,read,write,test source={
    :if ([/system script job print count-only where script="routing-lists-update" or script="routing-lists-rollback"] > 1) do={
        :error "routing-lists: another update or rollback is running"
    }

    :local selector [/ip firewall mangle find where comment="routing-lists-selector" and action=jump]
    :if ([:len $selector] != 1) do={ :error "routing-lists: expected exactly one selector jump" }
    :local currentChain [/ip firewall mangle get $selector jump-target]
    :local nextChain
    :if ($currentChain = "routing-lists-a") do={ :set nextChain "routing-lists-b" }
    :if ($currentChain = "routing-lists-b") do={ :set nextChain "routing-lists-a" }
    :if ([:typeof $nextChain] != "str") do={ :error "routing-lists: invalid selector target" }
    :if ([:len [/ip firewall mangle find where chain=$nextChain and !disabled]] = 0) do={
        :error "routing-lists: standby policy chain is missing"
    }

    :local refUrl "https://api.github.com/repos/AbdulBashirov/mikrotik-routing-lists-output/git/ref/heads/main"
    :local rawBase "https://raw.githubusercontent.com/AbdulBashirov/mikrotik-routing-lists-output"
    :local refReply [/tool fetch url=$refUrl check-certificate=yes output=user as-value]
    :local refData [:deserialize from=json value=($refReply->"data") options=json.no-string-conversion]
    :local revision (($refData->"object")->"sha")
    :if (([:len $revision] != 40) or ($revision ~ "[^0-9a-f]")) do={
        :error "routing-lists: invalid publication revision"
    }
    :local snapshotUrl ($rawBase . "/" . $revision)
    :local manifestReply [/tool fetch url=($snapshotUrl . "/manifest.json") check-certificate=yes output=user as-value]
    :local manifestData [:deserialize from=json value=($manifestReply->"data") options=json.no-string-conversion]
    :if (($manifestData->"schema_version") != 1) do={ :error "routing-lists: unsupported manifest version" }
    :local ruInfo ($manifestData->"ru_direct")
    :local vpnInfo ($manifestData->"force_vpn")
    :local ruCount ($ruInfo->"cidr_count")
    :local vpnCount ($vpnInfo->"cidr_count")
    :local ruDigest ($ruInfo->"txt_sha512")
    :local vpnDigest ($vpnInfo->"txt_sha512")
    :if (([:typeof $ruCount] != "num") or ([:typeof $vpnCount] != "num") or ($ruCount < 1000) or ($vpnCount < 100)) do={
        :error "routing-lists: invalid manifest counts"
    }
    :if (([:len $ruDigest] != 128) or ([:len $vpnDigest] != 128) or ($ruDigest ~ "[^0-9a-f]") or ($vpnDigest ~ "[^0-9a-f]")) do={
        :error "routing-lists: missing or invalid SHA-512 in manifest"
    }

    :local payloadId [:convert ($ruDigest . $vpnDigest) from=raw to=hex transform=sha512]
    :local readyComment ($ruCount . "," . $vpnCount . "," . $payloadId)
    :local currentReady ($currentChain . "-ready")
    :local currentRu ($currentChain . "-ru")
    :local currentVpn ($currentChain . "-vpn")
    :if (([:len [/ip firewall address-list find where list=$currentReady and comment=$readyComment]] = 1) and \
         ([/ip firewall address-list print count-only where list=$currentRu] = $ruCount) and \
         ([/ip firewall address-list print count-only where list=$currentVpn] = $vpnCount)) do={
        :log info ("routing-lists: lists already active at " . $revision)
        :return true
    }

    :local fetchList do={
        :local pendingFile "routing-lists-download.txt"
        /file remove [find where name=$pendingFile]
        /tool fetch url=$1 dst-path=$pendingFile check-certificate=yes
        :local pendingId [/file find where name=$pendingFile]
        :local pendingSize [/file get $pendingId size]
        :if (($pendingSize = 0) or ($pendingSize > ($3 * 19))) do={
            :error "routing-lists: invalid list size"
        }
        :local listData ""
        :while ([:len $listData] < $pendingSize) do={
            :local readResult [/file read file=$pendingFile offset=[:len $listData] chunk-size=32768 as-value]
            :local readData ($readResult->"data")
            :if ([:len $readData] = 0) do={ :error "routing-lists: incomplete download" }
            :set listData ($listData . $readData)
        }
        /file remove $pendingId
        :if (([:convert $listData from=raw to=hex transform=sha512] != $2) or ([:len $listData] != $pendingSize)) do={
            :error "routing-lists: list checksum mismatch"
        }
        :return $listData
    }
    :local ruData [$fetchList ($snapshotUrl . "/ru-direct.txt") $ruDigest $ruCount]
    :local vpnData [$fetchList ($snapshotUrl . "/force-vpn.txt") $vpnDigest $vpnCount]

    :local nextRu ($nextChain . "-ru")
    :local nextVpn ($nextChain . "-vpn")
    :local nextReady ($nextChain . "-ready")
    :local managedTag "routing-lists-managed"
    :if ([:len [/ip firewall address-list find where (list=$nextRu or list=$nextVpn) and comment!=$managedTag]] > 0) do={
        :error "routing-lists: standby lists contain unmanaged entries"
    }

    # Invalidate rollback before reusing the standby lists.
    /ip firewall address-list remove [find where list=$nextReady]
    /ip firewall address-list remove [find where list=$nextRu or list=$nextVpn]
    :local stageList do={
        :local cursor 0
        :local stagedCount 0
        :while ($cursor < [:len $1]) do={
            :local lineEnd [:find $1 "\n" $cursor]
            :if ([:typeof $lineEnd] != "num") do={ :error "routing-lists: missing final newline" }
            :local cidr [:pick $1 $cursor $lineEnd]
            :if (!($cidr ~ "^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+/[0-9]+\$")) do={
                :error "routing-lists: invalid IPv4 CIDR"
            }
            /ip firewall address-list add list=$2 address=$cidr comment=$4
            :set stagedCount ($stagedCount + 1)
            :set cursor ($lineEnd + 1)
        }
        :if (($stagedCount != $3) or ([/ip firewall address-list print count-only where list=$2] != $3)) do={
            :error "routing-lists: staged list count does not match manifest"
        }
    }
    $stageList $ruData $nextRu $ruCount $managedTag
    $stageList $vpnData $nextVpn $vpnCount $managedTag
    /ip firewall address-list add list=$nextReady address=127.0.0.1 comment=$readyComment
    # One jump selects both lists together.
    /ip firewall mangle set $selector jump-target=$nextChain
    :log info ("routing-lists: activated " . $nextChain . " at " . $revision)
}

add name=routing-lists-rollback policy=read,write,test source={
    :if ([/system script job print count-only where script="routing-lists-update" or script="routing-lists-rollback"] > 1) do={
        :error "routing-lists: another update or rollback is running"
    }

    :local selector [/ip firewall mangle find where comment="routing-lists-selector" and action=jump]
    :if ([:len $selector] != 1) do={ :error "routing-lists: expected exactly one selector jump" }
    :local currentChain [/ip firewall mangle get $selector jump-target]
    :local previousChain
    :if ($currentChain = "routing-lists-a") do={ :set previousChain "routing-lists-b" }
    :if ($currentChain = "routing-lists-b") do={ :set previousChain "routing-lists-a" }
    :if ([:typeof $previousChain] != "str") do={ :error "routing-lists: invalid selector target" }
    :if ([:len [/ip firewall mangle find where chain=$previousChain and !disabled]] = 0) do={
        :error "routing-lists: rollback policy chain is missing"
    }

    :local readyList ($previousChain . "-ready")
    :local readyEntry [/ip firewall address-list find where list=$readyList and address=127.0.0.1]
    :if ([:len $readyEntry] != 1) do={ :error "routing-lists: no verified rollback pair" }
    :local readyFields [:toarray [/ip firewall address-list get $readyEntry comment]]
    :local ruCount [:tonum ($readyFields->0)]
    :local vpnCount [:tonum ($readyFields->1)]
    :local previousRu ($previousChain . "-ru")
    :local previousVpn ($previousChain . "-vpn")
    :if (([:len $readyFields] != 3) or ([:typeof $ruCount] != "num") or ([:typeof $vpnCount] != "num") or \
         ($ruCount < 1000) or ($vpnCount < 100) or \
         ([/ip firewall address-list print count-only where list=$previousRu] != $ruCount) or \
         ([/ip firewall address-list print count-only where list=$previousVpn] != $vpnCount)) do={
        :error "routing-lists: rollback pair is incomplete"
    }

    /system scheduler disable [find where name="routing-lists-update"]
    /ip firewall mangle set $selector jump-target=$previousChain
    :log warning ("routing-lists: rolled back to " . $previousChain . "; automatic updates paused")
}
