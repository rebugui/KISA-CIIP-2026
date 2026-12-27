<?xml version='1.0' encoding='utf-8'?>
<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0">
  <xsl:output method="text" encoding="UTF-8" />
  <xsl:param name="mode" />
  <xsl:template match="/">
    <xsl:if test="//*[@*[contains(., '&#10;') or contains(., '&#13;') or contains(., '&#9;')]]">
      <xsl:message terminate="yes">Unsupported control character in XML attribute</xsl:message>
    </xsl:if>
    <xsl:text>ROOT</xsl:text>
    <xsl:text>&#9;</xsl:text>
    <xsl:value-of select="local-name(/*)" />
    <xsl:text>&#9;</xsl:text>
    <xsl:value-of select="namespace-uri(/*)" />
    <xsl:text>&#10;</xsl:text>
    <xsl:choose>
      <xsl:when test="$mode='users' or $mode='passwords' or $mode='user-candidates'">
        <xsl:for-each select="/*/*[local-name()='group' and namespace-uri()=namespace-uri(/*)]">
          <xsl:text>GROUP</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space((@groupname[string(.)] | @name[not(string(../@groupname))])[1])" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(@roles)" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
        <xsl:for-each select="/*/*[local-name()='user' and namespace-uri()=namespace-uri(/*)]">
          <xsl:text>USER</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:variable name="login" select="translate(string((@username[string(.)] | @name[not(string(../@username))])[1]),'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz')" />
          <xsl:choose>
            <xsl:when test="$mode='user-candidates'"><xsl:value-of select="$login" /></xsl:when>
            <xsl:otherwise><xsl:value-of select="$login='admin' or $login='tomcat' or $login='root'" /></xsl:otherwise>
          </xsl:choose>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="boolean(string(@password))" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(@roles)" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(@groups)" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='handlers'">
        <xsl:for-each select="//Realm/CredentialHandler">
          <xsl:text>HANDLER</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="@className" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="translate(@algorithm,&quot;abcdefghijklmnopqrstuvwxyz&quot;,&quot;ABCDEFGHIJKLMNOPQRSTUVWXYZ&quot;)" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='links'">
        <xsl:text>LINK</xsl:text>
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="count(//Context/Resources[translate(@allowLinking,'TRUE','true')='true'])" />
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="count(//Context[@aliases])+count(//Context/Resources[* or (@allowLinking and not(translate(@allowLinking,'TRUEFALS','truefals')='true' or translate(@allowLinking,'TRUEFALS','truefals')='false'))])" />
        <xsl:text>&#10;</xsl:text>
        <!-- Tomcat 7 reads allowLinking from Context: enabled, unrecognised, all without aliases. -->
        <xsl:text>CTX&#9;</xsl:text>
        <xsl:value-of select="count(//Context[translate(@allowLinking,'TRUE','true')='true'])" />
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="count(//Context[not(@aliases)][@allowLinking and not(translate(@allowLinking,'TRUEFALS','truefals')='true' or translate(@allowLinking,'TRUEFALS','truefals')='false')])" />
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="count(//Context[@allowLinking and not(@aliases)])" />
        <xsl:text>&#10;</xsl:text>
      </xsl:when>
      <xsl:when test="$mode='datasources'">
        <xsl:text>JDBC</xsl:text>
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="boolean(//*[local-name()='Resource' or local-name()='ResourceLink' or local-name()='resource-ref'][@type='javax.sql.DataSource' or starts-with(@name,'jdbc/') or *[local-name()='res-type' and normalize-space(.)='javax.sql.DataSource']])" />
        <xsl:text>&#10;</xsl:text>
      </xsl:when>
      <xsl:when test="$mode='ldap'">
        <xsl:text>OBS</xsl:text>
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="count(//Realm[@className='JNDIRealm' or substring(@className,string-length(@className)-9)='.JNDIRealm'])" />
        <xsl:text>&#10;</xsl:text>
        <xsl:text>LINK&#9;0&#9;</xsl:text>
        <xsl:value-of select="count(//Realm[contains(@className,'JAASRealm')])" />
        <xsl:text>&#10;</xsl:text>
        <xsl:text>DIGEST&#9;</xsl:text>
        <xsl:value-of select="count(//Realm[contains(@className,'JNDIRealm')][string(@userPassword) and not(CredentialHandler) and (translate(@digest,'mdsha','MDSHA')='MD5' or translate(@digest,'mdsha','MDSHA')='SHA' or translate(@digest,'mdsha','MDSHA')='SHA-1')])" />
        <xsl:text>&#10;</xsl:text>
      </xsl:when>
      <xsl:when test="$mode='contexts'">
        <xsl:text>OBS</xsl:text>
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="count(//Context[string(@docBase) or string(@path)])" />
        <xsl:text>&#10;</xsl:text>
        <xsl:text>LINK&#9;0&#9;</xsl:text>
        <xsl:value-of select="count(//Context[string(@aliases)])" />
        <xsl:text>&#10;</xsl:text>
      </xsl:when>
      <xsl:when test="$mode='proxy'">
        <xsl:text>PROXY</xsl:text>
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="count(/Server/Service/Connector)" />
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="count(/Server/Service/Connector[string(@proxyName) or string(@proxyPort)])" />
        <xsl:text>&#10;</xsl:text>
      </xsl:when>
      <xsl:when test="$mode='limits'">
        <xsl:for-each select="/*/*[local-name()='servlet' and namespace-uri()=namespace-uri(/*)]/*[local-name()='multipart-config' and namespace-uri()=namespace-uri(/*)]">
          <xsl:text>LIMIT</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="count(*[local-name()='max-file-size' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(*[local-name()='max-file-size' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="count(*[local-name()='max-request-size' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(*[local-name()='max-request-size' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='listings' or $mode='cgi' or $mode='mappings' or $mode='ssi'">
        <xsl:for-each select="/*/*[local-name()='servlet' and namespace-uri()=namespace-uri(/*)]">
          <xsl:text>COMP</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="'servlet'" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(*[local-name()='servlet-name' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(*[local-name()='servlet-class' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#10;</xsl:text>
          <xsl:for-each select="*[local-name()='init-param' and namespace-uri()=namespace-uri(/*)][normalize-space(*[local-name()='param-name' and namespace-uri()=namespace-uri(/*)])=&quot;listings&quot;]">
            <xsl:text>LIST</xsl:text>
            <xsl:text>&#9;</xsl:text>
            <xsl:value-of select="normalize-space(../*[local-name()='servlet-name' and namespace-uri()=namespace-uri(/*)])" />
            <xsl:text>&#9;</xsl:text>
            <xsl:value-of select="normalize-space(*[local-name()='param-value' and namespace-uri()=namespace-uri(/*)])" />
            <xsl:text>&#10;</xsl:text>
          </xsl:for-each>
        </xsl:for-each>
        <xsl:for-each select="/*/*[local-name()='servlet-mapping' and namespace-uri()=namespace-uri(/*)][*[local-name()='url-pattern' and namespace-uri()=namespace-uri(/*)][normalize-space(.) != &quot;&quot;]]">
          <xsl:text>MAP</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="'servlet'" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(*[local-name()='servlet-name' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
        <xsl:for-each select="/*/*[local-name()='filter' and namespace-uri()=namespace-uri(/*)]">
          <xsl:text>COMP</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="'filter'" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(*[local-name()='filter-name' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(*[local-name()='filter-class' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
        <xsl:for-each select="/*/*[local-name()='filter-mapping' and namespace-uri()=namespace-uri(/*)][*[local-name()='url-pattern' and namespace-uri()=namespace-uri(/*)][normalize-space(.) != &quot;&quot;] or *[local-name()='servlet-name' and namespace-uri()=namespace-uri(/*)][normalize-space(.) != &quot;&quot;]]">
          <xsl:text>MAP</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="'filter'" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(*[local-name()='filter-name' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='hosts'">
        <xsl:for-each select="/Server/Service/Engine/Host">
          <xsl:text>HOST</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="concat('v',@appBase)" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="concat('v',@xmlBase)" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="concat('v',../@name)" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="concat('v',@name)" />
          <xsl:text>&#10;</xsl:text>
          <xsl:for-each select="Context[@docBase]">
            <xsl:text>DEPLOY</xsl:text>
            <xsl:text>&#9;</xsl:text>
            <xsl:value-of select="concat('v',@docBase)" />
            <xsl:text>&#10;</xsl:text>
          </xsl:for-each>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='endpoints'">
        <xsl:text>COUNT&#9;</xsl:text>
        <xsl:value-of select="count(/Server/Service/Connector[not(contains(@protocol,'AJP'))])" />
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="count(/Server/Service/Engine/Host)" />
        <xsl:text>&#10;</xsl:text>
        <xsl:for-each select="//Valve[contains(@className,'AccessLogValve')]">
          <xsl:text>LOGDIR&#9;v</xsl:text>
          <xsl:value-of select="@directory" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='host-context'">
        <xsl:for-each select="/Context[@docBase]">
          <xsl:text>DEPLOY</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="concat('v',@docBase)" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
      </xsl:when>
    </xsl:choose>
  </xsl:template>
</xsl:stylesheet>
