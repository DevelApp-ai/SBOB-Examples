<%@ Page Language="VB" %>
<%-- Benign lab page (scenario E, issue #35). Serves as the pre-auth request target;
     carries no behavior of its own. Watermark: SBoB-Examples NemesIIS lab, loopback-only. --%>
<script runat="server">
    Sub Page_Load()
        Response.Write("iis2shell-lab-ok")
    End Sub
</script>
<html><body>iis2shell lab</body></html>
