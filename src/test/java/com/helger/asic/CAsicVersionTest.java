/*
 * Copyright (C) 2015-2017 difi (www.difi.no)
 * Copyright (C) 2018-2026 Philip Helger (www.helger.com)
 * philip[at]helger[dot]com
 *
 * This Source Code Form is subject to the terms of the
 * Mozilla Public License, v. 2.0.
 * If a copy of the MPL was not distributed
 * with this file, You can obtain one at
 * https://mozilla.org/MPL/2.0/
 */
package com.helger.asic;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;

import org.junit.Test;

/**
 * Test class for class {@link CAsicVersion}.
 *
 * @author Philip Helger
 */
public final class CAsicVersionTest
{
  @Test
  public void testBasic ()
  {
    assertNotNull (CAsicVersion.BUILD_VERSION);
    assertNotEquals ("undefined", CAsicVersion.BUILD_VERSION);
    assertFalse (CAsicVersion.BUILD_VERSION.contains ("${"));
    assertNotNull (CAsicVersion.BUILD_TIMESTAMP);
    assertNotEquals ("undefined", CAsicVersion.BUILD_TIMESTAMP);
    assertFalse (CAsicVersion.BUILD_TIMESTAMP.contains ("${"));
  }
}
